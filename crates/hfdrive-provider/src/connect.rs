//! Finalize an exact persisted preview. Connect re-runs preview generation,
//! compares every accepted reviewed input, then — behind the final consent —
//! rechecks live bucket and namespace ownership and runs the guarded
//! bootstrap: the exact reviewed binding record under `If-None-Match: *`, the
//! post-consent capability probe, and the explicit `HEAD` initialization under
//! the persisted bootstrap identities. The runtime is released into running
//! state only after any required initialization and only while the latest
//! durable pause still allows it. A connected setup replays the same
//! recognized bootstrap and never re-initializes over an existing `HEAD`;
//! its already-registered root is admitted through the persisted-registration
//! restore, never through admission without an expected registration ID.

use hfdrive_core::ids::{ConnectionId, GenerationId, ItemId, OperationId, SetupId};
use hfdrive_core::storage::DriveBinding;
use hfdrive_hf::NativeLease;
use hfdrive_protocol as wire;
use hfdrive_publication::coordinator::HeadVersion;
use hfdrive_publication::probe::{ProbeMode, ProbeRequest};
use hfdrive_publication::transport::{ControlKey, ControlRecord};
use hfdrive_publication::{PublicationError, PublishOutcome};
use hfdrive_state::ConnectionMode as StoredMode;
use tokio_util::sync::CancellationToken;

use crate::setup_namespace::{BootstrapIds, WorkspaceBindingRecord, WorkspaceState};
use crate::sync::publish::Initialization;
use crate::{
    Provider,
    operations::error,
    storage::{engine_failure, invalid, native_failure, remote_failure},
};

/// Every input the accepted review fixes and `connect` re-compares against the
/// refreshed preview before any effect. Dispatch-time capability-probe
/// evidence (`evidence_fingerprint`, `evidence_generation`) is deliberately
/// absent: it is produced after the final writable consent and is never review
/// evidence — a resumed bootstrap must not be forced through another review
/// because its own probe recorded results. The first credential reference is
/// fenced into the existing review; replacing one invalidates that document.
const REVIEWED_INPUTS: [&str; 19] = [
    "binding",
    "mode",
    "visibility",
    "enable",
    "established",
    "requires_review",
    "binding_observed",
    "root_item_id",
    "bootstrap",
    "head_generation",
    "head_commit_id",
    "ordinary_inventory_fingerprint",
    "ordinary_file_count",
    "unverified_content",
    "reserved_conflicts",
    "local_fingerprint",
    "local_scan_generation",
    "local_scan_complete",
    "entries",
];

pub(crate) struct ConnectRegistryFinalization {
    pub(crate) setup_id: SetupId,
    pub(crate) replay: bool,
    pub(crate) preview_id: SetupId,
    pub(crate) root_path: std::path::PathBuf,
    pub(crate) mode: StoredMode,
    pub(crate) evidence_generation: u64,
    pub(crate) probed_credential: Option<hfdrive_state::CredentialRef>,
}

impl Provider {
    pub(crate) async fn connect(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        request: wire::ConnectRequest,
        evidence: crate::storage::ReservationEvidence,
    ) -> Result<wire::ConnectResult, wire::ProtocolError> {
        // This is the account reserved by the IPC operation, not a fresh
        // capture of whichever interactive session happens to be current now.
        self.require_active_account(profile.account_key)?;
        // The activation revision captured with the request's reservation is
        // pinned from **entry**: every later boundary — the registry
        // finalization, the public visibility persistence, the attachment and
        // the publication/release — requires it alongside its own
        // permit-scoped admission, so a same-account re-login during any wait
        // makes the request obsolete before it leaves a finalized row,
        // installs a runtime or releases one.
        let activation_pin = evidence.activation_revision;
        let preview_id = SetupId::from_uuid(request.preview_id)
            .map_err(|_| invalid("A nonzero preview identifier is required"))?;
        let operation_id = OperationId::from_uuid(request.operation_id)
            .map_err(|_| invalid("A nonzero connect operation identifier is required"))?;
        // ID, root, mode and the accepted document come from one durable
        // record; no second read can pair an old review with a newer folder.
        let setup = self.find_preview(profile.account_key, preview_id).await?;
        let setup_id = setup.setup_id;
        let connection = setup.connection_id;
        // The disconnect marker revision was captured with the request's
        // **original target reservation** — before the preview lookup, the
        // root admission, the registry finalization and the installation
        // gate — and is carried unchanged: a Disconnect landing in any of
        // those waits carries a newer revision and wins there; this request
        // never reads a fresh revision after waiting.
        let admitted_marker = evidence.marker_revision;
        let mut accepted = setup.preview_json.clone().ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The preview does not exist for this account",
            )
        })?;
        // A replayed finalize or a deliberate second connect: the setup is
        // already Connected. Its reviewed bootstrap is resumed — never minted
        // again and never re-initialized over an existing `HEAD` — and no
        // status is reported until any required initialization has finished.
        let replay = setup.phase == hfdrive_state::SetupPhase::Connected
            && setup.status == hfdrive_state::SetupStatus::Connected;
        if setup.phase == hfdrive_state::SetupPhase::Connected && !replay {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The setup is not connected and cannot replay a bootstrap",
            ));
        }
        // The account registry commits before the setup journal reaches
        // Connected. Either that row or separately persisted live ownership is
        // binding confirmation, even while consent is still the original
        // Active preview. Such retries resume; they never re-enable.
        let registration_confirmed = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?
            .is_some();
        // Local registration alone selects connected-replay behavior and its
        // baseline. Binding confirmation is independent ownership evidence:
        // a first attach (or an Enable interrupted before registration) has no
        // local baseline to load, but its confirmed binding still cannot be
        // recreated after it disappears.
        let registered = replay || registration_confirmed;
        let root = setup.root_path.clone().ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::PreviewChanged,
                "The preview has no local root",
            )
        })?;
        let stored_mode = setup.mode.ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::PreviewChanged,
                "The preview has no access mode",
            )
        })?;
        let evidence_generation = accepted
            .get("evidence_generation")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| preview_changed_key("evidence_generation"))?;
        let mut accepted_visibility_revision = accepted
            .get("visibility_revision")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        // Only a local registration proves that this device already reviewed
        // and adopted its local baseline. A confirmed remote binding can be
        // observed by a first attach too; it must never bypass the fresh local
        // scan and full reviewed-input comparison.
        if !registration_confirmed {
            if setup.status != hfdrive_state::SetupStatus::Active
                && setup.status != hfdrive_state::SetupStatus::Connected
            {
                return Err(error(
                    wire::ProtocolErrorCode::Conflict,
                    "The setup reservation is not active or connected",
                ));
            }
            // ---- 1. Re-run the read-only preview; compare every reviewed input ----
            // The re-run is completely bucket-read-only and replaces the
            // durable preview only when the reviewed inputs changed, so the
            // refreshed result is ready to review before a deliberate retry.
            let root_text = root
                .to_str()
                .ok_or_else(|| {
                    error(
                        wire::ProtocolErrorCode::LocalRootInvalid,
                        "The local root is not valid UTF-8",
                    )
                })?
                .to_owned();
            let mode = match stored_mode {
                StoredMode::ReadOnly => wire::ConnectionMode::ReadOnly,
                StoredMode::Writable => wire::ConnectionMode::Writable,
            };
            let refreshed_result = self
                .preview_connect_for_guarded(
                    profile,
                    wire::PreviewConnectRequest {
                        operation_id: *OperationId::new().as_uuid(),
                        connection_id: *connection.as_uuid(),
                        root_path: root_text,
                        mode,
                    },
                    Some((preview_id, evidence_generation)),
                )
                .await?;
            // The CAS predecessor is the preview produced by this exact
            // refresh, never whichever preview a later read happens to find.
            // A second empty-root preview can compare identically on content;
            // only this returned identity proves the restored root is still
            // the one this Connect refreshed.
            let refreshed_id = SetupId::from_uuid(refreshed_result.preview_id)
                .map_err(|_| preview_changed_key("preview_id"))?;
            let refreshed = self
                .state
                .get_setup(setup_id)
                .await
                .map_err(crate::operations::state_error)?
                .ok_or_else(|| {
                    error(
                        wire::ProtocolErrorCode::NotFound,
                        "The setup reservation does not exist",
                    )
                })?
                .preview_json
                .ok_or_else(|| {
                    error(
                        wire::ProtocolErrorCode::PreviewChanged,
                        "The refreshed preview was not persisted",
                    )
                })?;
            if let Some(key) = reviewed_input_change(&accepted, &refreshed) {
                // The refreshed document stays in place as the review basis
                // for a deliberate retry; nothing here mutates the bucket.
                return Err(preview_changed_key(key));
            }
            // Observing our exact binding is durable ownership evidence, not a
            // change to the user's consent. Keep the original review facts but
            // persist confirmation separately so a later disappearance cannot
            // authorize another create on retry.
            if stored_mode == StoredMode::Writable
                && refreshed
                    .get("binding_observed")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
            {
                accepted["binding_confirmed"] = serde_json::Value::Bool(true);
            }
            // The refreshed run proved the accepted review still holds. Restore
            // its original ID only while that exact refreshed review is still
            // current; a concurrent second preview wins instead of being
            // overwritten by this older request.
            let restored = self
                .state
                .attach_setup_preview_guarded(
                    setup_id,
                    Some((refreshed_id, evidence_generation)),
                    accepted.clone(),
                    root.clone(),
                    stored_mode,
                )
                .await
                .map_err(crate::operations::state_error)?;
            if restored.is_none() {
                return Err(preview_changed(
                    "A newer preview replaced the refreshed review before finalization",
                ));
            }
        }

        // Re-read one coherent current record after the conditional refresh.
        // The native probe below uses this exact credential reference, while
        // finalization independently requires it to remain current.
        let setup = self
            .state
            .get_setup(setup_id)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The setup reservation does not exist",
                )
            })?;
        let current_preview_id = setup
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get("preview_id"))
            .and_then(serde_json::Value::as_str);
        let reviewed_credential = accepted
            .get("credential_ref")
            .and_then(serde_json::Value::as_str);
        if current_preview_id != Some(preview_id.to_string().as_str())
            || setup.root_path.as_ref() != Some(&root)
            || setup.mode != Some(stored_mode)
            || setup.evidence_generation != evidence_generation
            || reviewed_credential.is_some_and(|expected| {
                setup.credential_ref.as_ref().map(|value| value.0.as_str()) != Some(expected)
            })
        {
            return Err(preview_changed(
                "The accepted preview or probed credentials changed before dispatch",
            ));
        }

        // ---- 2/3. Final consent: public-history gate, live recheck, plan ----
        // A registered writer is made safe immediately after the bucket's
        // Public visibility is verified, before inventory/control reads or any
        // later planning failure can abandon that observation.
        let live = self
            .read_live_namespace(
                profile,
                &setup,
                registered,
                accepted_visibility_revision,
                activation_pin,
            )
            .await?;
        if let Some(installed) = live.installed_visibility_revision {
            accepted_visibility_revision = installed;
        }
        let initialization_complete = if registered {
            self.state
                .open_account(profile.account_key)
                .await
                .map_err(crate::operations::state_error)?
                .baseline(connection)
                .await
                .map_err(crate::operations::state_error)?
                .applied_commit
                .is_some()
        } else {
            false
        };
        let planned = if registered {
            plan_resumption(
                &setup.binding,
                &accepted,
                &live,
                initialization_complete,
                request.accept_public_history,
                request.accept_review,
            )
        } else {
            plan_dispatch(
                &setup.binding,
                &accepted,
                &live,
                request.accept_public_history,
                request.accept_review,
            )
        };
        // The Public observation (including its in-memory quiesce) was
        // installed by `read_live_namespace` before any of these fallible
        // checks. A refusal or changed inventory must not undo or repeat it.
        let plan = planned?;

        if plan.reviewed.mode == StoredMode::Writable
            && live.state.binding_record() == Some(&plan.binding_record)
            && !plan.reviewed.binding_confirmed
        {
            let confirmed = self
                .state
                .confirm_setup_binding(setup_id)
                .await
                .map_err(crate::operations::state_error)?;
            if confirmed.is_none() {
                return Err(preview_changed(
                    "The accepted preview changed before binding confirmation was persisted",
                ));
            }
            accepted["binding_confirmed"] = serde_json::Value::Bool(true);
        }

        let engine = self
            .engine
            .as_ref()
            .ok_or_else(crate::operations::internal)?;
        let validated = self
            .admit_connect_target(profile.account_key, connection, &root, &setup.binding)
            .await?;

        // ---- Guarded bootstrap effects, in the reviewed order ----
        let probed_credential = setup.credential_ref.clone();
        let mut capability_evidence = None;
        if let Some(probe_run) = plan.probe_run {
            let record = crate::probe::setup_connection_record(&setup, ProbeMode::Full);
            let probed_credential = probed_credential.clone().ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::StorageSetupRequired,
                    "A writable connect requires supplemental publication credentials",
                )
            })?;
            let parts = self.native_parts(&record, profile)?;
            let transport = parts.transport.ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::StorageSetupRequired,
                    "A writable connect requires supplemental publication credentials",
                )
            })?;
            let lease = parts.control.capture_lease().map_err(native_failure)?;
            let cancel = &self.operations.cancellation;
            // The exact reviewed binding record under `If-None-Match: *`,
            // before any probe or user-file effect. A recognized existing
            // record is resumed, never rewritten.
            if plan.create_binding {
                // The dispatched immutable identity is durable before the
                // external effect and is not consent-scoped. A credential
                // replacement while this PUT is outstanding therefore keeps
                // the exact root/bootstrap IDs, and the later successful
                // confirmation still lands on that identity.
                let dispatched = self
                    .state
                    .dispatch_setup_binding(setup_id, preview_id, evidence_generation, operation_id)
                    .await
                    .map_err(crate::operations::state_error)?;
                if dispatched.is_none() {
                    return Err(preview_changed(
                        "The accepted preview changed or its binding create is already claimed",
                    ));
                }
                let mut proven_noncreation = false;
                if let Err(failure) = self
                    .create_reviewed_binding(
                        &transport,
                        &lease,
                        &setup.binding,
                        &plan.binding_record,
                        cancel,
                        &mut proven_noncreation,
                    )
                    .await
                {
                    self.state
                        .settle_setup_binding_create(setup_id, operation_id, proven_noncreation)
                        .await
                        .map_err(crate::operations::state_error)?;
                    return Err(failure);
                }
                let confirmed = self
                    .state
                    .confirm_setup_binding_create(setup_id, operation_id)
                    .await
                    .map_err(crate::operations::state_error)?;
                if confirmed.is_none() {
                    return Err(preview_changed(
                        "The accepted preview changed after binding creation; retry resumes the confirmed binding",
                    ));
                }
            }
            // The full capability probe runs only after the consent and the
            // binding ownership, under the preview-persisted run identity, so
            // a retry or resume reuses the very same probe namespace.
            let account = self
                .state
                .open_account(profile.account_key)
                .await
                .map_err(crate::operations::state_error)?;
            let probe = ProbeRequest {
                run_id: probe_run,
                connection_id: connection,
                setup_id: Some(setup_id),
                mode: ProbeMode::Full,
                staging_dir: self
                    .paths
                    .account(profile.account_key)
                    .drive(setup.binding.workspace_id)
                    .base()
                    .join("probe"),
            };
            let report = self
                .execute_storage_probe(
                    &account,
                    &probe,
                    ProbeMode::Full,
                    setup.binding.clone(),
                    Some(transport),
                )
                .await?;
            // Cross-API create/replace preconditions must be proven before any
            // user file is touched.
            let proof = serde_json::to_value(&report).map_err(|_| crate::operations::internal())?;
            if !crate::setup::probe_proves_writable(&proof, connection) {
                return Err(error(
                    wire::ProtocolErrorCode::StorageSetupRequired,
                    "The capability probe did not prove guarded publication; no user file was touched",
                ));
            }
            if !replay {
                self.persist_probe_evidence(
                    setup_id,
                    evidence_generation,
                    probed_credential,
                    &report,
                )
                .await?;
            }
            capability_evidence = Some(self.probe_result(&report).await?);
        }

        // ---- Registry sides before any CFAPI work ----
        // A reviewed local/remote collision is preserved before the runtime
        // starts observing the root: the local file moves to its deterministic
        // conflict name, then ordinary sync brings the Hub object back at the
        // original path. Both versions stay ordinary bucket objects.
        if stored_mode == StoredMode::Writable {
            preserve_reviewed_local_collisions(&root, &accepted, connection)?;
        }
        // The durable registry commit is inside the same account admission as
        // the runtime installation. A request displaced while awaiting this
        // lease is rejected before it can finalize A's durable row.
        self.require_active_account(profile.account_key)?;
        let _engine_account = self
            .ensure_engine_account(engine, profile.account_key)
            .await?;
        self.require_activation_pin(activation_pin)?;
        self.finalize_connect_registry(
            profile.account_key,
            ConnectRegistryFinalization {
                setup_id,
                replay,
                preview_id,
                root_path: root.clone(),
                mode: stored_mode,
                evidence_generation,
                probed_credential,
            },
        )
        .await?;
        self.require_activation_pin(activation_pin)?;
        let record = self
            .state
            .reconcile_connections()
            .await
            .map_err(crate::operations::state_error)?
            .into_iter()
            .find(|record| {
                record.connection_id == connection && record.account_key == profile.account_key
            })
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The finalized connection is missing",
                )
            })?;
        let remote = self.remote_for(&record, profile)?;
        let account = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let drive = self
            .paths
            .account(profile.account_key)
            .drive(record.binding.workspace_id);
        // The admission lease is retained through installation and release:
        // sign-out cannot drain between those effects, and an interactive
        // account switch is rechecked at each one.
        // Validation evidence is complete and no engine effect has happened
        // yet; a test can hold the request immediately before installation.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        // The reserved account is rechecked unconditionally immediately
        // before the installation: a switch observed anywhere up to here
        // makes the request obsolete before a single registration or runtime
        // exists for it, so nothing is ever installed into a newer account's
        // engine.
        self.require_active_account(profile.account_key)?;
        let (_activation, admission) = self.admit_account_commit(profile.account_key).await?;
        let account_key = profile.account_key;
        let guard = admission.registration_guard(account_key, self.session_source());
        // The guard also pins the activation revision captured with the
        // reservation: a same-account re-login during any of the waits
        // advances it and the request becomes obsolete before it installs,
        // persists visibility or releases a runtime under a freshly captured
        // revision.
        let guard = evidence.pin_activation(&guard, self.auth.clone());
        // The marker revision captured with the target reservation is carried
        // unchanged here; the engine clears it under the lifecycle lock
        // immediately before the runtime is published, and only at that exact
        // revision: a marker a newer Disconnect rewrote wins and the
        // provisional runtime is drained instead of published.
        let release_guard = guard.clone();
        let connected = engine
            .connect_with_marker(
                crate::sync::ConnectionConfig {
                    connection_id: connection,
                    workspace: record.binding.workspace_id,
                    root_item_id: plan.reviewed.root_item_id,
                    device_id: self.device_id,
                    root,
                    staging_dir: drive.snapshots(),
                    recovery_dir: self.paths.account(profile.account_key).recovery(),
                    mode: record.mode,
                    // Every installation starts paused. The fenced release
                    // below performs the first resume after initialization and
                    // the final reserved-account check.
                    start_paused: true,
                },
                crate::sync::ConnectionServices {
                    remote,
                    root_item_id: plan.reviewed.root_item_id,
                },
                &validated,
                account,
                move || {
                    self.require_active_account(account_key)
                        .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                    if admission.is_current() {
                        Ok(())
                    } else {
                        Err(crate::sync::EngineError::AccountChanged)
                    }
                },
                guard,
                admitted_marker,
            )
            .await;
        // Installation's registration fence must not be held into the later
        // visibility persistence, which acquires its own admission permit.
        drop(_activation);
        connected.map_err(engine_failure)?;
        // The explicit Connect admitted the pre-existing disconnect marker;
        // a marker written by a **newer** Disconnect during this request wins
        // here — the provisional runtime is left to that Disconnect's own
        // teardown and the request reports the conflict.
        if engine.is_disconnected(connection) {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "the connection was disconnected while the connect was running",
            ));
        }

        // ---- The explicit initialization, then — and only then — resume ----
        if plan.initialize_head {
            match engine
                .initialize(connection, &plan.reviewed.bootstrap)
                .await
                .map_err(engine_failure)?
            {
                Initialization::Established => {}
                Initialization::Raced { current } => {
                    return Err(racing_winner(
                        current.as_ref(),
                        &setup.binding,
                        &plan.reviewed,
                    ));
                }
                Initialization::Unknown => {
                    return Err(error(
                        wire::ProtocolErrorCode::Conflict,
                        "The guarded initialization has an unknown outcome; reconnecting resumes the same bootstrap",
                    ));
                }
            }
        }
        // The admission lease is retained through the release below: it is
        // never released between the installation above and that release, so
        // the two are one atomic admission against sign-out.
        self.release_installed_connection_with_visibility_cas(
            profile.account_key,
            _engine_account,
            connection,
            capability_evidence,
            Some((
                live.visibility == wire::Visibility::Public,
                accepted_visibility_revision,
                request.accept_public_history,
            )),
            &release_guard,
            plan.initialize_head,
        )
        .await
    }

    /// Commits the registry sides only while the caller holds the reserved
    /// account's engine-admission lease. The post-lease check is deliberately
    /// at the durable effect: an A→B switch during lease acquisition or at this
    /// boundary rejects the request before changing A's setup or connection.
    /// The current activation revision: test and evidence capture read it
    /// without exposing the auth manager.
    #[cfg(test)]
    pub(crate) fn activation_revision(&self) -> u64 {
        self.auth.activation_revision()
    }

    /// Requires the activation revision captured with the request's
    /// reservation: a same-account re-login during any wait advances it and
    /// makes the request obsolete at this boundary.
    fn require_activation_pin(&self, expected: u64) -> Result<(), wire::ProtocolError> {
        if self.auth.activation_revision() == expected {
            Ok(())
        } else {
            Err(error(
                wire::ProtocolErrorCode::Conflict,
                "the active account changed while the request was running; retry from the active account",
            ))
        }
    }

    pub(crate) async fn finalize_connect_registry(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        finalization: ConnectRegistryFinalization,
    ) -> Result<(), wire::ProtocolError> {
        let ConnectRegistryFinalization {
            setup_id,
            replay,
            preview_id,
            root_path,
            mode,
            evidence_generation,
            probed_credential,
        } = finalization;
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        let (_activation, admission) = self.admit_account_commit(account_key).await?;
        let committed = match (replay, probed_credential) {
            (true, Some(credential)) => {
                self.state
                    .reconcile_setup_commits_preview_probed(
                        setup_id,
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        credential,
                        move || admission.is_current(),
                    )
                    .await
            }
            (true, None) => {
                // A read-only replay has no post-consent probe to fence.
                self.state
                    .reconcile_setup_commits_preview(
                        setup_id,
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        move || admission.is_current(),
                    )
                    .await
            }
            (false, Some(credential)) => {
                self.state
                    .finalize_setup_preview_probed(
                        setup_id,
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        credential,
                        move || admission.is_current(),
                    )
                    .await
            }
            (false, None) => {
                self.state
                    .finalize_setup_preview(
                        setup_id,
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        move || admission.is_current(),
                    )
                    .await
            }
        }
        .map_err(crate::operations::state_error)?;
        if committed.is_none() {
            return Err(preview_changed(
                "The accepted preview or active account changed before registry finalization; review the refreshed preview",
            ));
        }
        Ok(())
    }

    /// Admission evidence for one connect target's local root. The expected
    /// registration identity is always the connection's own: a root that
    /// already carries this connection's registration — an already-connected
    /// setup's replay, or a fresh Connect operation against an
    /// already-registered root — is admitted through the persisted-registration
    /// restore, which proves the registration ownership and the recorded
    /// volume and adopts the existing registration. Admission without an
    /// expected registration ID refuses such a root as unowned and is used
    /// only for a target that cannot own a registration yet.
    pub(crate) async fn admit_connect_target(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        connection: ConnectionId,
        root: &std::path::Path,
        binding: &DriveBinding,
    ) -> Result<hfdrive_windows::filesystem::validate::ValidatedRoot, wire::ProtocolError> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(crate::operations::internal)?;
        let account = self
            .state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let registration = crate::sync::registry::load_registration(&account, connection)
            .await
            .map_err(|failure| engine_failure(crate::sync::EngineError::Admission(failure)))?;
        let record = account
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?;
        if registration.is_none() && record.is_none() {
            // A brand-new target has no persisted registration identity and no
            // registry row: it cannot own a Windows registration yet, so the
            // plain admission (which refuses every unowned registration) is
            // the exact proof for it.
            let evidence = engine
                .admit(connection, root, binding)
                .await
                .map_err(engine_failure)?;
            return Ok(evidence.validated);
        }
        let record = record.ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The finalized connection is missing",
            )
        })?;
        // A crash can leave the account-side connection committed while the
        // setup is still Active. Its persisted root is authoritative: native
        // admission proof for that old root must never authorize previewing or
        // connecting a different candidate folder.
        if record.root_path.as_path() != root {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The candidate local root does not match the persisted connection root",
            ));
        }
        let restored = crate::sync::registry::restore_connections(
            &account,
            std::slice::from_ref(&record),
            self.paths.base(),
            &self.user_sid,
        )
        .await
        .map_err(|failure| {
            tracing::warn!(error = %failure, connection = %connection, "connect target registration restore failed");
            engine_failure(crate::sync::EngineError::Admission(failure))
        })?;
        // The restored entry is the admission proof: this target is admitted
        // exactly when its own entry is among them. Restore skips a missing
        // root without an error, so an empty result is the original evidence
        // that the local root is unavailable.
        restored
            .into_iter()
            .find(|entry| entry.record.connection_id == connection)
            .map(|entry| entry.validated)
            .ok_or_else(|| error(
                wire::ProtocolErrorCode::NotFound,
                "The local folder or volume is unavailable; restore it to resume synchronization",
            ))
    }

    /// Persists a live Public observation without history consent and quiesces
    /// the writer only while that exact durable block is still current. This
    /// deliberately does not write the `paused` setting. The returned revision
    /// is present when this observation was installed rather than superseded.
    pub(crate) async fn persist_refused_public_observation(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        connection: ConnectionId,
        expected_revision: u64,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<Option<u64>, wire::ProtocolError> {
        self.require_active_account(account_key)?;
        let (_activation, admission) = self.admit_account_commit(account_key).await?;
        // The worker predicate carries the request's own admission: the
        // verification-time Public observation is persisted under the
        // admission the repair was authorized for, never a newer one.
        let write_guard = original.clone();
        let worker_admission = admission.clone();
        let (installed_revision, _, quiesce_revision) = self
            .state
            .record_connected_visibility_if(connection, true, expected_revision, false, move || {
                worker_admission.is_current() && write_guard.is_admitted()
            })
            .await
            .map_err(crate::operations::state_error)?;
        self.require_active_account(account_key)?;
        if !admission.is_current() || !original.is_admitted() {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The active account changed while the public visibility observation was being persisted",
            ));
        }
        if let (Some(engine), Some(_)) = (&self.engine, quiesce_revision) {
            let account = self
                .state
                .open_account(account_key)
                .await
                .map_err(crate::operations::state_error)?;
            engine
                .quiesce_guarded_async(connection, || async move {
                    self.require_active_account(account_key)
                        .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                    let (record, observed_release_revision) = account
                        .get_connection_for_runtime_release(connection)
                        .await?;
                    let mut record = record.ok_or(crate::sync::EngineError::UnknownConnection)?;
                    let release = hfdrive_state::acquire_runtime_release_permit().await;
                    if hfdrive_state::runtime_release_revision() != observed_release_revision {
                        record = account
                            .get_connection(connection)
                            .await?
                            .ok_or(crate::sync::EngineError::UnknownConnection)?;
                    }
                    self.require_active_account(account_key)
                        .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                    if !admission.is_current() {
                        return Err(crate::sync::EngineError::AccountChanged);
                    }
                    // The global revision is only a snapshot-freshness hint:
                    // unrelated accounts and stores may advance it. The actual
                    // decision is this connection's current durable gate under
                    // the permit, so unrelated writes never suppress quiesce,
                    // while a newer accepted Public release always does.
                    if crate::storage::public_consent_outstanding(&record) {
                        Ok(Some(release))
                    } else {
                        Ok(None)
                    }
                })
                .await
                .map_err(engine_failure)?;
        }
        Ok(installed_revision)
    }

    /// Releases one just-installed connection and measures its status. The
    /// latest durable pause wins: a Pause committed while the installation ran
    /// is never undone by this release, and an installation that started its
    /// runtime running is paused back to the committed intent. The admission
    /// lease is dropped before `connection_status` is measured, so the status
    /// residency walk can never block an unrelated Pause or SignOut behind
    /// the engine lease.
    #[cfg(test)]
    pub(crate) async fn release_installed_connection(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        engine_account: tokio::sync::MutexGuard<'_, Option<hfdrive_core::ids::AccountKey>>,
        connection: ConnectionId,
        capability_evidence: Option<wire::ProbeStorageResult>,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<wire::ConnectResult, wire::ProtocolError> {
        self.release_installed_connection_with_visibility(
            account_key,
            engine_account,
            connection,
            capability_evidence,
            None,
            original,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn release_installed_connection_with_visibility(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        engine_account: tokio::sync::MutexGuard<'_, Option<hfdrive_core::ids::AccountKey>>,
        connection: ConnectionId,
        capability_evidence: Option<wire::ProbeStorageResult>,
        replay_visibility: Option<bool>,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<wire::ConnectResult, wire::ProtocolError> {
        let replay_visibility = match replay_visibility {
            Some(public) => {
                let setup = self
                    .state
                    .get_setup_by_connection(connection)
                    .await
                    .map_err(crate::operations::state_error)?
                    .ok_or_else(|| {
                        error(
                            wire::ProtocolErrorCode::NotFound,
                            "The connection has no durable setup reservation",
                        )
                    })?;
                let revision = setup
                    .preview_json
                    .as_ref()
                    .and_then(|preview| preview.get("visibility_revision"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                Some((public, revision, true))
            }
            None => None,
        };
        self.release_installed_connection_with_visibility_cas(
            account_key,
            engine_account,
            connection,
            capability_evidence,
            replay_visibility,
            original,
            false,
        )
        .await
    }

    /// Releases an installed runtime and persists fresh or replay visibility
    /// only if no newer preview has advanced the revision captured before its
    /// remote observation. The accepted revision is checked again inside the
    /// engine's final runtime-map release, after the durable pause lookup.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn release_installed_connection_with_visibility_cas(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        engine_account: tokio::sync::MutexGuard<'_, Option<hfdrive_core::ids::AccountKey>>,
        connection: ConnectionId,
        capability_evidence: Option<wire::ProbeStorageResult>,
        replay_visibility: Option<(bool, u64, bool)>,
        original: &crate::sync::registry::AdmissionGuard,
        reconcile_after_resume: bool,
    ) -> Result<wire::ConnectResult, wire::ProtocolError> {
        let engine = self
            .engine
            .as_ref()
            .ok_or_else(crate::operations::internal)?;
        // The reserved account is still the active one before the release: an
        // account switch anywhere in this span makes the request obsolete
        // before it can resume anything under a newer account's session.
        self.require_active_account(account_key)?;
        // Visibility is part of admission to release, not something to settle
        // after it. A stale Private replay rejected by a newer Public review
        // therefore leaves the just-installed runtime paused and still demands
        // explicit public-history consent on the next attempt.
        let accepted_release_revision = if let Some((
            public,
            expected_revision,
            accept_public_history,
        )) = replay_visibility
        {
            let (_activation, admission) = self.admit_account_commit(account_key).await?;
            // The visibility worker predicate carries the request's own
            // admission: a same-account login after installation can never
            // commit the consent this release already rejected.
            let visibility_guard = original.clone();
            let recorded = self
                .state
                .record_connected_visibility_if(
                    connection,
                    public,
                    expected_revision,
                    accept_public_history,
                    move || admission.is_current() && visibility_guard.is_admitted(),
                )
                .await
                .map_err(crate::operations::state_error)?;
            let Some(recorded) = recorded.1 else {
                return Err(error(
                    wire::ProtocolErrorCode::Conflict,
                    "A newer replay or account activation changed the visibility review; reconnect to observe it again",
                ));
            };
            Some(recorded)
        } else {
            None
        };
        let account = self
            .state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let pause_committed = account
            .settings(format!("connection/{connection}/paused"))
            .await
            .map_err(crate::operations::state_error)?
            .is_some_and(|row| row.value_json.as_bool() == Some(true));
        // The durable-intent read above can await. Recheck the reservation at
        // the actual release effect, not merely before that read: an
        // interactive A→B switch must never resume A's installed runtime.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        self.require_active_account(account_key)?;
        if pause_committed {
            engine
                .pause_guarded(connection, || {
                    // The closure runs under the engine's lifecycle lock,
                    // immediately before the synchronous pause, and ends with
                    // the request's own admission (which reads the revision
                    // last): a same-account login while this request waited
                    // can never let a stale Connect pause the runtime and
                    // report success.
                    self.require_active_account(account_key)
                        .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                    if !original.is_admitted() {
                        return Err(crate::sync::EngineError::AccountChanged);
                    }
                    Ok(())
                })
                .await
                .map_err(engine_failure)?;
        } else {
            self.resume_reserved_connection_at_visibility(
                engine,
                account_key,
                connection,
                accepted_release_revision,
                original,
            )
            .await?;
        }
        // A writable Enable's first round runs as soon as the release has
        // resumed the runtime, before the result status is measured. A durable
        // pause that won the release leaves the runtime paused, so this is a
        // no-op round; drive() itself records any health failure.
        if reconcile_after_resume {
            engine
                .reconcile_now(connection)
                .await
                .map_err(engine_failure)?;
        }
        drop(engine_account);
        Ok(wire::ConnectResult {
            connection_id: *connection.as_uuid(),
            status: self.connection_status(connection).await?,
            capability_evidence,
        })
    }

    /// One live read-only observation of the selected bucket and its reserved
    /// namespace, used by the final consent recheck.
    pub(crate) async fn read_live_namespace(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        setup: &hfdrive_state::SetupRecord,
        registered: bool,
        expected_visibility_revision: u64,
        activation_pin: u64,
    ) -> Result<LiveNamespace, wire::ProtocolError> {
        let cancel = &self.operations.cancellation;
        let control = self.native_control(profile.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        let summary =
            crate::setup::verify_bucket_location(&control, &lease, &setup.binding.bucket, cancel)
                .await?;
        let visibility = if summary.private {
            wire::Visibility::Private
        } else {
            wire::Visibility::Public
        };
        let installed_visibility_revision = if registered && visibility == wire::Visibility::Public
        {
            // The visibility boundary requires the reservation's activation
            // pin alongside the setup-time admission.
            self.require_activation_pin(activation_pin)?;
            let visibility_auth = self.auth.clone();
            let visibility_guard = crate::sync::registry::AdmissionGuard::new(move || {
                visibility_auth.activation_revision() == activation_pin
            });
            self.persist_refused_public_observation(
                profile.account_key,
                setup.connection_id,
                expected_visibility_revision,
                &visibility_guard,
            )
            .await?
        } else {
            None
        };
        let inventory = crate::setup_namespace::read_bucket_inventory(
            &control,
            &lease,
            &setup.binding.bucket,
            cancel,
        )
        .await?;
        let head_state = crate::setup_namespace::read_head_state(
            &control,
            &lease,
            &setup.binding.bucket,
            cancel,
        )
        .await?;
        let native = control
            .open_store(setup.binding.clone())
            .map_err(native_failure)?;
        let binding_state =
            crate::setup_namespace::read_binding_state(&native, &lease, cancel).await?;
        let state =
            crate::setup_namespace::classify_namespace(&inventory, &head_state, &binding_state)
                .map_err(|rejection| crate::setup_namespace::namespace_rejection(&rejection))?;
        Ok(LiveNamespace {
            visibility,
            installed_visibility_revision,
            fingerprint: crate::setup_namespace::ordinary_fingerprint(&inventory).to_string(),
            state,
        })
    }

    /// Creates the exact reviewed `.hfdrive/sync/binding.json` with
    /// `If-None-Match: *`. A racing (or uncertain) create is never replaced or
    /// rewritten: the winner is verified and joining it requires a fresh
    /// review, and an identical record is this bootstrap's own earlier create.
    async fn create_reviewed_binding(
        &self,
        transport: &hfdrive_publication::S3Transport,
        lease: &NativeLease,
        binding: &DriveBinding,
        reviewed: &WorkspaceBindingRecord,
        cancel: &CancellationToken,
        proven_noncreation: &mut bool,
    ) -> Result<(), wire::ProtocolError> {
        let key = ControlKey::binding();
        let body = ControlRecord::new(
            reviewed
                .encode()
                .map_err(|_| crate::operations::internal())?,
        )
        .map_err(|_| crate::operations::internal())?;
        match transport.create_control(lease, &key, body, cancel).await {
            Ok(PublishOutcome::Committed) => Ok(()),
            Ok(PublishOutcome::PreconditionFailed) | Ok(PublishOutcome::Ambiguous) => {
                let winner = match transport.read_control(lease, &key, cancel).await {
                    Ok(record) => Some(
                        WorkspaceBindingRecord::decode(record.body())
                            .map_err(|failure| conflict_document(&failure.to_string()))?,
                    ),
                    Err(PublicationError::Absent) => None,
                    Err(failure) => return Err(remote_failure(failure.into())),
                };
                match winner {
                    Some(winner) if winner == *reviewed => Ok(()),
                    Some(winner) if winner.covers(binding) => Err(error(
                        wire::ProtocolErrorCode::PreviewChanged,
                        "A racing initializer created the workspace binding record; review the refreshed preview before joining it",
                    )),
                    Some(_) => Err(error(
                        wire::ProtocolErrorCode::Conflict,
                        "The workspace binding record names different storage; it is never replaced",
                    )),
                    None => Err(error(
                        wire::ProtocolErrorCode::Conflict,
                        "The guarded binding create has an unknown outcome; reconnecting resumes the same bootstrap",
                    )),
                }
            }
            Err(failure) => {
                // A direct 403 is definitive proof that this create was not
                // performed. Transport/cancellation and failed winner reads
                // remain unanswered, never misrecorded as safe to replace.
                *proven_noncreation = matches!(&failure, PublicationError::PermissionDenied);
                Err(remote_failure(failure.into()))
            }
        }
    }

    pub(crate) async fn find_preview(
        &self,
        account: hfdrive_core::ids::AccountKey,
        preview_id: SetupId,
    ) -> Result<hfdrive_state::SetupRecord, wire::ProtocolError> {
        for setup in self
            .state
            .list_setups(Some(account))
            .await
            .map_err(crate::operations::state_error)?
        {
            let Some(preview) = &setup.preview_json else {
                continue;
            };
            if preview
                .get("preview_id")
                .and_then(serde_json::Value::as_str)
                == Some(preview_id.to_string().as_str())
            {
                return Ok(setup);
            }
        }
        Err(error(
            wire::ProtocolErrorCode::NotFound,
            "The preview does not exist for this account",
        ))
    }
}

// ---------------------------------------------------------------------------
// Review comparison and dispatch planning (pure)
// ---------------------------------------------------------------------------

/// The first reviewed input whose value changed between the accepted and the
/// refreshed preview, if any. Presentation samples derived from `entries` are
/// covered by the plan comparison itself.
fn reviewed_input_change(
    accepted: &serde_json::Value,
    refreshed: &serde_json::Value,
) -> Option<&'static str> {
    REVIEWED_INPUTS.into_iter().find(|key| {
        if accepted.get(*key) == refreshed.get(*key) {
            return false;
        }
        // Enable may have stopped immediately after creating its own binding
        // and before registry finalization. Only that exact Enable review may
        // accept false -> true without another consent: the binding, root and
        // shared bootstrap identities are still compared below, and
        // `check_binding_record` requires the live record to equal them.
        // Disappearance, an established attach, and every different winner
        // remain changes.
        if *key == "binding_observed"
            && accepted.get("enable").and_then(serde_json::Value::as_bool) == Some(true)
            && accepted
                .get("established")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            && accepted.get(*key).and_then(serde_json::Value::as_bool) == Some(false)
            && refreshed.get(*key).and_then(serde_json::Value::as_bool) == Some(true)
        {
            return false;
        }
        true
    })
}

/// Public buckets expose both current files and retained history under the
/// bucket's own permissions; the explicit consent is required before any
/// remote mutation.
fn require_public_consent(
    visibility: wire::Visibility,
    accept_public_history: bool,
) -> Result<(), wire::ProtocolError> {
    if visibility == wire::Visibility::Public && !accept_public_history {
        return Err(error(
            wire::ProtocolErrorCode::InvalidRequest,
            "A public bucket requires accepting that its current files and retained history are accessible under the bucket's permissions",
        ));
    }
    Ok(())
}

/// Resolves reviewed `different_content` collisions by moving the local file
/// to a deterministic conflict name before the sync runtime starts. The
/// remote object keeps its ordinary key; both versions then synchronize as
/// separate items. The rename is idempotent for a retried connect.
fn preserve_reviewed_local_collisions(
    root: &std::path::Path,
    accepted: &serde_json::Value,
    connection: ConnectionId,
) -> Result<(), wire::ProtocolError> {
    let Some(entries) = accepted.get("entries").and_then(|value| value.as_array()) else {
        return Ok(());
    };
    let occupied: std::collections::BTreeSet<Vec<u8>> = entries
        .iter()
        .filter_map(|entry| entry.get("relative_path").and_then(|value| value.as_str()))
        .map(hfdrive_core::names::collision_key)
        .collect();
    for entry in entries {
        let action = entry.get("action").and_then(|value| value.as_str());
        let collision = entry.get("collision_kind").and_then(|value| value.as_str());
        let has_local = entry
            .get("has_local")
            .and_then(|value| value.as_bool())
            .unwrap_or_else(|| entry.get("local").is_some_and(|value| !value.is_null()));
        let has_remote = entry
            .get("has_remote")
            .and_then(|value| value.as_bool())
            .unwrap_or_else(|| entry.get("remote").is_some_and(|value| !value.is_null()));
        let preserve = (collision == Some("different_content")
            && has_local
            && has_remote
            && matches!(action, Some("keep_both" | "requires_review")))
            || (collision == Some("case_collision") && has_local);
        if !preserve {
            continue;
        }
        let Some(relative) = entry.get("relative_path").and_then(|value| value.as_str()) else {
            continue;
        };
        let source = root.join(relative);
        let conflict_id = hfdrive_core::ids::ConflictId::from_uuid(uuid::Uuid::new_v5(
            connection.as_uuid(),
            relative.as_bytes(),
        ))
        .map_err(|_| crate::operations::internal())?;
        let parent = std::path::Path::new(relative)
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""));
        let file_name = std::path::Path::new(relative)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::PreviewChanged,
                    "A colliding local path is no longer representable",
                )
            })?;
        let candidate = |name: &str| {
            let path = parent.join(name);
            let text = path.to_string_lossy().replace('\\', "/");
            (path, text)
        };
        let candidate_key = |text: &str| hfdrive_core::names::collision_key(text);
        let source_exists = std::fs::symlink_metadata(&source)
            .map(|metadata| metadata.file_type().is_file())
            .unwrap_or(false);
        if !source_exists {
            // A retry after the rename sees the conflict copy and no source.
            let already_moved = hfdrive_core::reconcile::ConflictNames::new(file_name, conflict_id)
                .take(32)
                .any(|name| {
                    let (path, _) = candidate(&name);
                    root.join(path).exists()
                });
            if already_moved {
                continue;
            }
            return Err(error(
                wire::ProtocolErrorCode::PreviewChanged,
                "A reviewed local collision changed before it could be preserved",
            ));
        }
        let mut renamed = false;
        for name in hfdrive_core::reconcile::ConflictNames::new(file_name, conflict_id) {
            let (relative_conflict, conflict_text) = candidate(&name);
            if occupied.contains(&candidate_key(&conflict_text)) {
                continue;
            }
            let destination = root.join(&relative_conflict);
            if destination.exists() {
                continue;
            }
            std::fs::rename(&source, &destination).map_err(|_| {
                error(
                    wire::ProtocolErrorCode::LocalRootInvalid,
                    "The local collision copy could not be created",
                )
            })?;
            renamed = true;
            break;
        }
        if !renamed {
            return Err(error(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "No free conflict name is available for the local collision",
            ));
        }
    }
    Ok(())
}

/// A preview that requires collision review authorizes dispatch only with the
/// caller's explicit acceptance of that exact reviewed plan. Checked while
/// planning, before any binding, probe, HEAD or registration effect.
fn require_review_consent(
    reviewed: &ReviewedSetup,
    accept_review: bool,
) -> Result<(), wire::ProtocolError> {
    if reviewed.requires_review && !accept_review {
        return Err(error(
            wire::ProtocolErrorCode::InvalidRequest,
            "The preview requires review of its collisions; accept the reviewed plan before connecting",
        ));
    }
    Ok(())
}

/// One live read-only namespace observation.
pub(crate) struct LiveNamespace {
    /// Visibility freshly observed for this dispatch.
    visibility: wire::Visibility,
    /// The visibility revision installed by this dispatch's immediate Public
    /// safety observation, if it was still the current accepted review.
    installed_visibility_revision: Option<u64>,
    /// Complete ordinary-inventory fingerprint of the live bucket listing.
    fingerprint: String,
    /// The classified reserved namespace.
    state: WorkspaceState,
}

/// The reviewed identities one accepted preview persists.
#[derive(Debug)]
struct ReviewedSetup {
    mode: StoredMode,
    visibility: wire::Visibility,
    enable: bool,
    /// Whether the accepted preview requires explicit review of its
    /// collision plan. A preview without the field is an incomplete review
    /// and is rejected like any other missing reviewed input.
    requires_review: bool,
    /// Durable review identity, independent of the latest replaceable
    /// namespace-derived `enable` bit.
    established: bool,
    /// Whether the fixed binding record existed in this exact review. Its
    /// later disappearance is not authorization to recreate it.
    binding_observed: bool,
    /// Ownership confirmed by a live observation, guarded create, or committed
    /// account registry row. Unlike consent, this survives bootstrap retries.
    binding_confirmed: bool,
    /// The exact identity was durably dispatched to a guarded create. Even an
    /// uncertain outcome cannot be replaced by fresh IDs after consent changes.
    binding_dispatched: bool,
    /// A definitive service refusal proved that the dispatched create did not
    /// happen. Only this separate outcome permits another create of the same
    /// immutable identity; unanswered and confirmed outcomes never do.
    binding_create_rejected: bool,
    root_item_id: ItemId,
    bootstrap: BootstrapIds,
    /// Device/setup-local capability namespace. The bootstrap's historical
    /// probe id remains shared remote binding evidence; new previews persist
    /// this separate identity so two devices never clean each other's keys.
    probe_run_id: GenerationId,
    head_generation: Option<String>,
    head_commit_id: Option<String>,
    ordinary_inventory_fingerprint: String,
}

impl ReviewedSetup {
    fn from_preview(accepted: &serde_json::Value) -> Result<Self, wire::ProtocolError> {
        fn missing() -> wire::ProtocolError {
            error(
                wire::ProtocolErrorCode::PreviewChanged,
                "The accepted preview lacks reviewed inputs; review the refreshed preview",
            )
        }
        let text = |key: &str| {
            accepted
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let mode = match accepted.get("mode").and_then(serde_json::Value::as_str) {
            Some("read_only") => StoredMode::ReadOnly,
            Some("writable") => StoredMode::Writable,
            _ => return Err(missing()),
        };
        let visibility = match accepted
            .get("visibility")
            .and_then(serde_json::Value::as_str)
        {
            Some("private") => wire::Visibility::Private,
            Some("public") => wire::Visibility::Public,
            _ => return Err(missing()),
        };
        let enable = accepted
            .get("enable")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(missing)?;
        let requires_review = accepted
            .get("requires_review")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(missing)?;
        // Older previews derive the same identity from their original enable
        // review. New connected re-reviews persist it separately so a later
        // namespace-derived enable flip cannot authorize reinitialization.
        let established = accepted
            .get("established")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(!enable);
        let binding_observed = accepted
            .get("binding_observed")
            .and_then(serde_json::Value::as_bool)
            .ok_or_else(missing)?;
        let binding_confirmed = mode == StoredMode::Writable
            && accepted
                .get("binding_confirmed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(binding_observed);
        let binding_dispatched = mode == StoredMode::Writable
            && accepted
                .get("binding_dispatched")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(binding_confirmed);
        let binding_create_rejected = mode == StoredMode::Writable
            && accepted
                .get("binding_create_rejected")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
        let root_item_id = text("root_item_id")
            .and_then(|value| value.parse::<ItemId>().ok())
            .ok_or_else(missing)?;
        let bootstrap = accepted.get("bootstrap").cloned().ok_or_else(missing)?;
        let bootstrap: BootstrapIds = serde_json::from_value(bootstrap).map_err(|_| missing())?;
        bootstrap.validate().map_err(|_| missing())?;
        let probe_run_id = match accepted.get("probe_run_id") {
            Some(value) => value
                .as_str()
                .and_then(|text| text.parse::<GenerationId>().ok())
                .ok_or_else(missing)?,
            // Pre-device-local previews retain their original resume identity.
            // Every newly generated preview writes the separate field.
            None => bootstrap.probe_run().map_err(|_| missing())?,
        };
        let ordinary_inventory_fingerprint =
            text("ordinary_inventory_fingerprint").ok_or_else(missing)?;
        let head_generation = text("head_generation");
        let head_commit_id = text("head_commit_id");
        // Initialization intent and committed catalog identities are two
        // halves of one reviewed state: an enable has no committed `HEAD`, and
        // a connect review names one exactly.
        if enable == head_generation.is_some()
            || head_generation.is_some() != head_commit_id.is_some()
        {
            return Err(missing());
        }
        Ok(Self {
            mode,
            visibility,
            enable,
            requires_review,
            established,
            binding_observed,
            binding_confirmed,
            binding_dispatched,
            binding_create_rejected,
            root_item_id,
            bootstrap,
            probe_run_id,
            head_generation,
            head_commit_id,
            ordinary_inventory_fingerprint,
        })
    }

    /// The exact reviewed binding record for `.hfdrive/sync/binding.json`.
    fn binding_record(
        &self,
        binding: &DriveBinding,
    ) -> Result<WorkspaceBindingRecord, wire::ProtocolError> {
        Ok(WorkspaceBindingRecord::new(
            binding,
            self.root_item_id,
            &self.bootstrap,
        ))
    }
}

/// The exact dispatch one accepted review authorizes. Every remote mutation
/// `connect` may perform is derived here, so a read-only plan provably
/// contains none of them.
#[derive(Debug)]
struct DispatchPlan {
    reviewed: ReviewedSetup,
    /// The exact reviewed binding record.
    binding_record: WorkspaceBindingRecord,
    /// Create the binding record with `If-None-Match: *`; false when the live
    /// namespace already holds this exact recognized record — a resumed
    /// bootstrap never rewrites it.
    create_binding: bool,
    /// The preview-persisted capability-probe run identity (writable only).
    probe_run: Option<GenerationId>,
    /// Guarded `HEAD` initialization under the persisted bootstrap identities.
    initialize_head: bool,
}

#[cfg(test)]
impl DispatchPlan {
    /// The remote mutations this plan performs, in dispatch order. An empty
    /// list is the read-only guarantee: no binding, no probe, no write.
    fn mutations(&self) -> Vec<&'static str> {
        let mut steps = Vec::new();
        if self.create_binding {
            steps.push("create_binding");
        }
        if self.probe_run.is_some() {
            steps.push("capability_probe");
        }
        if self.initialize_head {
            steps.push("initialize_head");
        }
        steps
    }
}

/// The complete reviewed dispatch for a fresh final consent: every accepted
/// input must still match the live bucket and namespace, the public-history
/// consent must be given, and only then may the guarded bootstrap run.
fn plan_dispatch(
    binding: &DriveBinding,
    accepted: &serde_json::Value,
    live: &LiveNamespace,
    accept_public_history: bool,
    accept_review: bool,
) -> Result<DispatchPlan, wire::ProtocolError> {
    let reviewed = ReviewedSetup::from_preview(accepted)?;
    require_review_consent(&reviewed, accept_review)?;
    require_public_consent(reviewed.visibility, accept_public_history)?;
    require_established_namespace(&reviewed, live)?;
    require_established_for_read_only(&reviewed, live)?;
    let reviewed_record = reviewed.binding_record(binding)?;
    check_live_namespace(binding, &reviewed, &reviewed_record, live)?;
    let writable = reviewed.mode == StoredMode::Writable;
    let probe_run = writable.then_some(reviewed.probe_run_id);
    let initialize_head = writable && live.state.enable();
    require_bootstrap_author(&reviewed, initialize_head)?;
    Ok(DispatchPlan {
        reviewed,
        binding_record: reviewed_record,
        create_binding: writable && live.state.binding_record().is_none(),
        probe_run,
        initialize_head,
    })
}

/// A legacy binding without its exact immutable-commit author can be observed
/// or attached, but it can never authorize new initialization bytes. Reject
/// while planning, before the capability probe or any other remote mutation.
fn require_bootstrap_author(
    reviewed: &ReviewedSetup,
    initialize_head: bool,
) -> Result<(), wire::ProtocolError> {
    if initialize_head && reviewed.bootstrap.author_device_id.is_none() {
        return Err(error(
            wire::ProtocolErrorCode::UnsupportedFormat,
            "The legacy bootstrap does not prove its initial commit author; initialization cannot resume",
        ));
    }
    Ok(())
}

/// The dispatch for a connected replay: recognize the reviewed bootstrap
/// against the live namespace, finish the same initialization when its `HEAD`
/// is still missing, attach an existing valid `HEAD` without reinitializing,
/// and refuse foreign data. Once a setup is registered, ordinary inventory
/// drift is live sync work — never a review matter — so it is not compared
/// here (a connected setup cannot be re-reviewed).
fn plan_resumption(
    binding: &DriveBinding,
    accepted: &serde_json::Value,
    live: &LiveNamespace,
    initialization_complete: bool,
    accept_public_history: bool,
    accept_review: bool,
) -> Result<DispatchPlan, wire::ProtocolError> {
    let reviewed = ReviewedSetup::from_preview(accepted)?;
    require_review_consent(&reviewed, accept_review)?;
    require_public_consent(live.visibility, accept_public_history)?;
    require_established_namespace(&reviewed, live)?;
    let reviewed_record = reviewed.binding_record(binding)?;
    check_binding_record(binding, &reviewed_record, reviewed.binding_observed, live)?;
    if reviewed.mode == StoredMode::Writable && live.state.binding_record().is_none() {
        // A finalized writable registration proves dispatch already passed
        // binding ownership. Even an older accepted preview with
        // `binding_observed: false` cannot authorize creating it again after
        // that registration: disappearance is rejected before probe or HEAD
        // effects, so replay performs zero remote writes.
        return Err(preview_changed(
            "The writable connection's confirmed binding record is missing; replay cannot recreate it",
        ));
    }
    if reviewed.mode == StoredMode::ReadOnly {
        // Read-only attaches only to the same established committed workspace
        // and root: no binding, no probe, no writes.
        match &live.state {
            WorkspaceState::Established { head, .. }
                if head.workspace_id == binding.workspace_id
                    && head.root_item_id == reviewed.root_item_id =>
            {
                return Ok(DispatchPlan {
                    reviewed,
                    binding_record: reviewed_record,
                    create_binding: false,
                    probe_run: None,
                    initialize_head: false,
                });
            }
            WorkspaceState::Established { .. } => {
                return Err(conflict(
                    "The committed workspace does not match this read-only connection",
                ));
            }
            _ => {
                return Err(conflict(
                    "A read-only connection attaches only to an established valid committed workspace",
                ));
            }
        }
    }
    let probe_run = Some(reviewed.probe_run_id);
    match &live.state {
        WorkspaceState::Established { head, .. } => {
            if head.workspace_id != binding.workspace_id
                || head.root_item_id != reviewed.root_item_id
            {
                return Err(conflict(
                    "The committed workspace does not match this connection's reviewed identities",
                ));
            }
            let initialize_head = reviewed.enable && !initialization_complete;
            let own_bootstrap_head = head.commit_id
                == reviewed
                    .bootstrap
                    .commit()
                    .map_err(|_| preview_changed_key("bootstrap"))?
                && head.generation
                    == reviewed
                        .bootstrap
                        .generation()
                        .map_err(|_| preview_changed_key("bootstrap"))?;
            if initialize_head && !own_bootstrap_head {
                return Err(preview_changed(
                    "A racing initializer committed the workspace HEAD; review it before joining",
                ));
            }
            require_bootstrap_author(&reviewed, initialize_head)?;
            Ok(DispatchPlan {
                reviewed,
                binding_record: reviewed_record,
                create_binding: false,
                probe_run,
                // An exact own HEAD still passes through initialization to
                // persist its baseline; a completed bootstrap never rewinds a
                // later ordinary HEAD advancement.
                initialize_head,
            })
        }
        // The recognized interrupted bootstrap: resume the very same
        // initialization under the persisted identities, never minting
        // another workspace and never rewriting its binding record.
        WorkspaceState::ResumableBootstrap(_) => {
            if initialization_complete || !reviewed.enable {
                return Err(conflict(
                    "The reviewed committed workspace lost its HEAD; a missing established control record is never initialized over",
                ));
            }
            require_bootstrap_author(&reviewed, true)?;
            Ok(DispatchPlan {
                reviewed,
                binding_record: reviewed_record,
                create_binding: false,
                probe_run,
                initialize_head: true,
            })
        }
        WorkspaceState::Enable => Err(preview_changed(
            "The writable connection's confirmed binding record is missing; replay cannot recreate it",
        )),
    }
}

/// An established review never becomes a new enable merely because a later
/// replaceable preview observed the control namespace missing. This guard is
/// independent of `initialization_complete`: even before the first Applied
/// commit, only an established live namespace may continue that attachment.
fn require_established_namespace(
    reviewed: &ReviewedSetup,
    live: &LiveNamespace,
) -> Result<(), wire::ProtocolError> {
    if reviewed.established && !matches!(live.state, WorkspaceState::Established { .. }) {
        return Err(conflict(
            "The reviewed established workspace is missing; its binding and HEAD are never initialized over",
        ));
    }
    Ok(())
}

/// A read-only connection attaches only to an established committed workspace;
/// it never enables one.
fn require_established_for_read_only(
    reviewed: &ReviewedSetup,
    live: &LiveNamespace,
) -> Result<(), wire::ProtocolError> {
    if reviewed.mode == StoredMode::ReadOnly
        && (reviewed.enable || !matches!(live.state, WorkspaceState::Established { .. }))
    {
        return Err(conflict(
            "A read-only connection attaches only to an established valid committed workspace; it never enables one",
        ));
    }
    Ok(())
}

/// The live namespace must be exactly the reviewed one: same visibility, same
/// complete ordinary inventory, same committed catalog identities and the
/// same fixed binding record (or none yet). A verified racing winner is never
/// joined without a fresh review.
fn check_live_namespace(
    binding: &DriveBinding,
    reviewed: &ReviewedSetup,
    reviewed_record: &WorkspaceBindingRecord,
    live: &LiveNamespace,
) -> Result<(), wire::ProtocolError> {
    if live.visibility != reviewed.visibility {
        return Err(preview_changed(
            "The bucket visibility changed since the review",
        ));
    }
    if live.fingerprint != reviewed.ordinary_inventory_fingerprint {
        return Err(preview_changed(
            "The ordinary bucket inventory changed since the review",
        ));
    }
    let live_head = match &live.state {
        WorkspaceState::Established { head, .. } => Some((
            head.generation.to_string(),
            head.commit_id.to_string(),
            head.workspace_id,
            head.root_item_id,
        )),
        _ => None,
    };
    let reviewed_head = match (&reviewed.head_generation, &reviewed.head_commit_id) {
        (Some(generation), Some(commit)) => Some((generation.clone(), commit.clone())),
        (None, None) => None,
        _ => {
            return Err(preview_changed(
                "The accepted preview lacks coherent catalog identities",
            ));
        }
    };
    match (reviewed_head, live_head) {
        (None, None) => {}
        (
            Some((generation, commit)),
            Some((live_generation, live_commit, workspace, root_item)),
        ) => {
            if workspace != binding.workspace_id || root_item != reviewed.root_item_id {
                return Err(conflict(
                    "The committed workspace does not match this connection's reviewed identities",
                ));
            }
            if generation != live_generation || commit != live_commit {
                return Err(preview_changed(
                    "The committed catalog HEAD changed since the review",
                ));
            }
        }
        (Some(_), None) => {
            return Err(preview_changed(
                "The reviewed committed workspace is no longer established",
            ));
        }
        (None, Some(_)) => {
            return Err(preview_changed(
                "The workspace was initialized after the review",
            ));
        }
    }
    check_binding_record(
        binding,
        reviewed_record,
        reviewed.binding_observed
            || reviewed.binding_confirmed
            || (reviewed.binding_dispatched && !reviewed.binding_create_rejected),
        live,
    )
}

/// The fixed namespace binding record is created exactly once: an identical
/// record is the recognized resume of this bootstrap, a record covering the
/// reviewed storage is a verified racing winner needing a fresh review, and
/// anything else is foreign. A record present at review may never disappear
/// into an authorization to create it again.
fn check_binding_record(
    binding: &DriveBinding,
    reviewed_record: &WorkspaceBindingRecord,
    binding_observed: bool,
    live: &LiveNamespace,
) -> Result<(), wire::ProtocolError> {
    let Some(record) = live.state.binding_record() else {
        if binding_observed {
            return Err(preview_changed(
                "The reviewed workspace binding record disappeared; it is never recreated without a fresh reviewed remote state",
            ));
        }
        return Ok(());
    };
    if record == reviewed_record {
        return Ok(());
    }
    if record.covers(binding) {
        return Err(preview_changed(
            "A racing initializer created the workspace binding record; review the refreshed preview before joining it",
        ));
    }
    Err(conflict(
        "The workspace binding record names different storage; it is never replaced",
    ))
}

/// The verified `HEAD` winner of a lost conditional create: a winner for the
/// reviewed workspace joins only after a fresh review, foreign state is
/// refused and an absent re-read is never treated as a deletion.
fn racing_winner(
    current: Option<&HeadVersion>,
    binding: &DriveBinding,
    reviewed: &ReviewedSetup,
) -> wire::ProtocolError {
    match current {
        Some(version)
            if version.head.workspace_id == binding.workspace_id
                && version.head.root_item_id == reviewed.root_item_id =>
        {
            error(
                wire::ProtocolErrorCode::PreviewChanged,
                "A racing initializer committed the workspace HEAD; review the refreshed preview before joining it",
            )
        }
        Some(_) => conflict(
            "The committed workspace HEAD does not match this connection's reviewed identities",
        ),
        None => conflict(
            "The racing initialization is unresolved; reconnecting resumes the same bootstrap",
        ),
    }
}

fn preview_changed(message: &'static str) -> wire::ProtocolError {
    error(wire::ProtocolErrorCode::PreviewChanged, message)
}

fn preview_changed_key(key: &str) -> wire::ProtocolError {
    wire::ProtocolError {
        code: wire::ProtocolErrorCode::PreviewChanged,
        message: format!("Preview inputs changed ({key}); review the refreshed preview"),
        retry_after_ms: None,
    }
}

fn conflict(message: &'static str) -> wire::ProtocolError {
    error(wire::ProtocolErrorCode::Conflict, message)
}

fn conflict_document(detail: &str) -> wire::ProtocolError {
    wire::ProtocolError {
        code: wire::ProtocolErrorCode::Conflict,
        message: format!("The workspace binding record is not valid: {detail}"),
        retry_after_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::ids::{AccountKey, WorkspaceId};
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, Namespace, OwnerId, OwnerKind, RemotePrefix,
    };

    fn drive_binding() -> DriveBinding {
        DriveBinding {
            account_key: AccountKey::from_subject("https://huggingface.co", "connect-fixture"),
            workspace_id: WorkspaceId::from_uuid(uuid::Uuid::from_bytes([9; 16])).unwrap(),
            bucket: BucketBinding {
                owner_namespace: Namespace::new("alice".to_owned()).unwrap(),
                owner_id: OwnerId::new("owner-stable-1".to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                bucket_name: BucketName::new("bucket-name-1".to_owned()).unwrap(),
                bucket_id: BucketId::new("bucket-stable-1".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
        }
    }

    fn bootstrap() -> BootstrapIds {
        BootstrapIds {
            operation_id: uuid::Uuid::from_bytes([1; 16]),
            commit_id: uuid::Uuid::from_bytes([2; 16]),
            generation_id: uuid::Uuid::from_bytes([3; 16]),
            probe_run_id: uuid::Uuid::from_bytes([4; 16]),
            author_device_id: Some(uuid::Uuid::from_bytes([6; 16])),
            created_at: "2026-12-03T00:00:00Z".to_owned(),
        }
    }

    fn other_bootstrap() -> BootstrapIds {
        BootstrapIds {
            operation_id: uuid::Uuid::from_bytes([11; 16]),
            commit_id: uuid::Uuid::from_bytes([12; 16]),
            generation_id: uuid::Uuid::from_bytes([13; 16]),
            probe_run_id: uuid::Uuid::from_bytes([14; 16]),
            author_device_id: Some(uuid::Uuid::from_bytes([16; 16])),
            created_at: "2026-12-03T00:00:00Z".to_owned(),
        }
    }

    fn root_item() -> ItemId {
        ItemId::from_uuid(uuid::Uuid::from_bytes([5; 16])).unwrap()
    }

    fn established_head() -> hfdrive_core::format::HeadV1 {
        hfdrive_core::format::HeadV1 {
            format: hfdrive_core::format::FORMAT_NAME.to_owned(),
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            workspace_id: drive_binding().workspace_id,
            root_item_id: root_item(),
            commit_id: bootstrap().commit().unwrap(),
            generation: bootstrap().generation().unwrap(),
            required_features: hfdrive_core::format::required_features(),
        }
    }

    /// The committed catalog identities exactly as the reviewed preview names
    /// them for [`established_head`].
    fn established_head_ids() -> Option<(String, String)> {
        Some((
            bootstrap().generation().unwrap().to_string(),
            bootstrap().commit().unwrap().to_string(),
        ))
    }

    const FINGERPRINT: &str = "aabbcc";

    fn preview_json(
        ids: &BootstrapIds,
        mode: &str,
        visibility: wire::Visibility,
        enable: bool,
        head_ids: Option<(String, String)>,
        fingerprint: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "schema": "hfdrive-preview-v2",
            "binding": { "workspace_id": drive_binding().workspace_id.to_string() },
            "mode": mode,
            "visibility": match visibility {
                wire::Visibility::Private => "private",
                wire::Visibility::Public => "public",
            },
            "enable": enable,
            "established": !enable,
            "requires_review": false,
            "binding_observed": false,
            "root_item_id": root_item().to_string(),
            "bootstrap": serde_json::to_value(ids).unwrap(),
            "head_generation": head_ids.as_ref().map(|(generation, _)| serde_json::Value::from(generation.clone())),
            "head_commit_id": head_ids.map(|(_, commit)| serde_json::Value::from(commit)),
            "ordinary_inventory_fingerprint": fingerprint,
            "ordinary_file_count": 0,
            "unverified_content": [],
            "reserved_conflicts": [],
            "local_fingerprint": "dd",
            "local_scan_generation": 1,
            "local_scan_complete": true,
            "entries": [],
            "evidence_fingerprint": "ee",
            "evidence_generation": 0,
        })
    }

    fn observed(visibility: wire::Visibility, state: WorkspaceState) -> LiveNamespace {
        LiveNamespace {
            visibility,
            installed_visibility_revision: None,
            fingerprint: FINGERPRINT.to_owned(),
            state,
        }
    }

    // ---- public consent before any mutation ----

    #[test]
    fn reviewed_local_collision_moves_once_to_a_conflict_name() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(root.join(".secret"), b"local bytes").unwrap();
        let accepted = serde_json::json!({
            "entries": [{
                "relative_path": ".secret",
                "has_local": true,
                "has_remote": true,
                "local_size": 11,
                "remote_size": 12,
                "action": "keep_both",
                "collision_kind": "different_content"
            }]
        });
        let connection = ConnectionId::new();
        preserve_reviewed_local_collisions(root, &accepted, connection).unwrap();
        assert!(!root.join(".secret").exists());
        let moved: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(moved.len(), 1);
        assert_ne!(moved[0], ".secret");
        assert!(moved[0].contains("conflict"));
        assert_eq!(std::fs::read(root.join(&moved[0])).unwrap(), b"local bytes");
        // A retried connect sees the conflict copy and does not move it again.
        preserve_reviewed_local_collisions(root, &accepted, connection).unwrap();
        assert_eq!(std::fs::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn reviewed_case_collision_moves_the_local_spelling_only() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::write(root.join("Foo.txt"), b"local bytes").unwrap();
        let accepted = serde_json::json!({
            "entries": [
                {
                    "relative_path": "Foo.txt",
                    "has_local": true,
                    "has_remote": false,
                    "action": "requires_review",
                    "collision_kind": "case_collision"
                },
                {
                    "relative_path": "foo.txt",
                    "has_local": false,
                    "has_remote": true,
                    "action": "requires_review",
                    "collision_kind": "case_collision"
                }
            ]
        });
        preserve_reviewed_local_collisions(root, &accepted, ConnectionId::new()).unwrap();
        assert!(!root.join("Foo.txt").exists());
        let moved: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(moved.len(), 1);
        assert!(moved[0].contains("conflict"));
        assert_ne!(
            hfdrive_core::names::collision_key(&moved[0]),
            hfdrive_core::names::collision_key("foo.txt")
        );
        assert_eq!(std::fs::read(root.join(&moved[0])).unwrap(), b"local bytes");
    }

    #[test]
    fn public_consent_is_required_before_any_remote_mutation() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Public,
            true,
            None,
            FINGERPRINT,
        );
        let live = observed(wire::Visibility::Public, WorkspaceState::Enable);
        let refused = plan_dispatch(&binding, &accepted, &live, false, false).unwrap_err();
        assert!(matches!(
            refused.code,
            wire::ProtocolErrorCode::InvalidRequest
        ));
        // The consent is exactly what unlocks the mutations: without it no
        // dispatch exists, so nothing can be created, probed or written.
        let plan = plan_dispatch(&binding, &accepted, &live, true, false).unwrap();
        assert_eq!(
            plan.mutations(),
            vec!["create_binding", "capability_probe", "initialize_head"]
        );
        // A private bucket needs no such consent.
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let live = observed(wire::Visibility::Private, WorkspaceState::Enable);
        assert_eq!(
            plan_dispatch(&binding, &accepted, &live, false, false)
                .unwrap()
                .mutations(),
            vec!["create_binding", "capability_probe", "initialize_head"]
        );

        // Replay uses current visibility, not the old private review: a
        // private-to-public transition needs a fresh affirmative disclosure
        // before any probe or other mutation.
        let now_public = observed(wire::Visibility::Public, WorkspaceState::Enable);
        assert!(matches!(
            plan_resumption(&binding, &accepted, &now_public, false, false, false)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::InvalidRequest
        ));
        assert_eq!(
            plan_resumption(&binding, &accepted, &now_public, false, true, false)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::PreviewChanged,
            "even with public consent, a finalized replay never recreates a missing binding"
        );
    }

    // ---- reviewed collision consent before any mutation ----

    #[test]
    fn reviewed_collisions_require_explicit_acceptance() {
        let binding = drive_binding();
        let mut accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        accepted["requires_review"] = serde_json::Value::Bool(true);
        let live = observed(wire::Visibility::Private, WorkspaceState::Enable);

        let refused = plan_dispatch(&binding, &accepted, &live, false, false).unwrap_err();
        assert_eq!(refused.code, wire::ProtocolErrorCode::InvalidRequest);
        assert!(
            refused.message.contains("requires review"),
            "the refusal names the missing review consent: {refused:?}"
        );

        let plan = plan_dispatch(&binding, &accepted, &live, false, true).unwrap();
        assert_eq!(
            plan.mutations(),
            vec!["create_binding", "capability_probe", "initialize_head"]
        );

        // A connected replay enforces the same consent before any mutation.
        let mut established = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        established["requires_review"] = serde_json::Value::Bool(true);
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: Some(record),
            },
        );
        let refused =
            plan_resumption(&binding, &established, &live, true, false, false).unwrap_err();
        assert_eq!(refused.code, wire::ProtocolErrorCode::InvalidRequest);
        let plan = plan_resumption(&binding, &established, &live, true, false, true).unwrap();
        assert_eq!(plan.mutations(), vec!["capability_probe"]);
    }

    // ---- read-only zero writes ----

    #[test]
    fn read_only_dispatch_plans_no_remote_write() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "read_only",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: None,
            },
        );
        let plan = plan_dispatch(&binding, &accepted, &live, false, false).unwrap();
        assert!(
            plan.mutations().is_empty(),
            "read-only sends no binding, probe or write"
        );
        assert!(plan.probe_run.is_none());
        assert!(!plan.create_binding);
        assert!(!plan.initialize_head);
        let mut legacy_registration_markers = accepted.clone();
        legacy_registration_markers["binding_confirmed"] = serde_json::Value::Bool(true);
        legacy_registration_markers["binding_dispatched"] = serde_json::Value::Bool(true);
        assert!(
            plan_dispatch(&binding, &legacy_registration_markers, &live, false, false)
                .expect("read-only registration is not remote binding ownership")
                .mutations()
                .is_empty()
        );
        // A read-only connection never enables a workspace, on either path.
        let enable = preview_json(
            &bootstrap(),
            "read_only",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let fresh = observed(wire::Visibility::Private, WorkspaceState::Enable);
        let refusal = plan_dispatch(&binding, &enable, &fresh, false, false).unwrap_err();
        assert!(matches!(refusal.code, wire::ProtocolErrorCode::Conflict));
        let refusal = plan_resumption(&binding, &enable, &fresh, false, false, false).unwrap_err();
        assert!(matches!(refusal.code, wire::ProtocolErrorCode::Conflict));

        let accepted = preview_json(
            &bootstrap(),
            "read_only",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: None,
            },
        );
        assert!(
            plan_resumption(&binding, &accepted, &live, false, false, false)
                .unwrap()
                .mutations()
                .is_empty()
        );
        let mut wrong_root = established_head();
        wrong_root.root_item_id = ItemId::new();
        let drifted = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: wrong_root,
                binding: None,
            },
        );
        assert!(matches!(
            plan_resumption(&binding, &accepted, &drifted, false, false, false)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::Conflict
        ));
    }

    #[test]
    fn confirmed_first_attach_and_preregistration_retry_use_fresh_dispatch() {
        let binding = drive_binding();
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let mut attached = preview_json(
            &bootstrap(),
            "read_only",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        attached["binding_observed"] = serde_json::Value::Bool(true);
        attached["binding_confirmed"] = serde_json::Value::Bool(true);
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: Some(record.clone()),
            },
        );
        assert!(
            plan_dispatch(&binding, &attached, &live, false, false)
                .unwrap()
                .mutations()
                .is_empty(),
            "a first read-only attach needs no local baseline and no writes"
        );
        attached["mode"] = serde_json::json!("writable");
        assert_eq!(
            plan_dispatch(&binding, &attached, &live, false, false)
                .unwrap()
                .mutations(),
            vec!["capability_probe"],
            "a first writable attach plans normally without replay baseline state"
        );

        let mut enable = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        enable["binding_confirmed"] = serde_json::Value::Bool(true);
        let interrupted = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        let plan = plan_dispatch(&binding, &enable, &interrupted, false, false).unwrap();
        assert!(!plan.create_binding);
        assert!(plan.initialize_head);
    }

    // ---- racing binding/HEAD winner needs a fresh review ----

    #[test]
    fn racing_binding_or_head_winner_requires_fresh_review() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );

        // A racing initializer committed a HEAD after the review.
        let initialized = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: None,
            },
        );
        let refusal = plan_dispatch(&binding, &accepted, &initialized, true, false).unwrap_err();
        assert!(matches!(
            refusal.code,
            wire::ProtocolErrorCode::PreviewChanged
        ));

        // A racing initializer created a different binding record first.
        let winner = WorkspaceBindingRecord::new(&binding, root_item(), &other_bootstrap());
        let racing = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(winner),
        );
        let refusal = plan_dispatch(&binding, &accepted, &racing, true, false).unwrap_err();
        assert!(matches!(
            refusal.code,
            wire::ProtocolErrorCode::PreviewChanged
        ));
        let refusal =
            plan_resumption(&binding, &accepted, &racing, false, true, false).unwrap_err();
        assert!(matches!(
            refusal.code,
            wire::ProtocolErrorCode::PreviewChanged
        ));

        // A record for other storage is foreign, never joined.
        let foreign_binding = DriveBinding {
            bucket: BucketBinding {
                bucket_id: BucketId::new("bucket-stable-2".to_owned()).unwrap(),
                ..drive_binding().bucket
            },
            ..drive_binding()
        };
        let foreign =
            WorkspaceBindingRecord::new(&foreign_binding, root_item(), &other_bootstrap());
        let foreign = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(foreign),
        );
        let refusal = plan_dispatch(&binding, &accepted, &foreign, true, false).unwrap_err();
        assert!(matches!(refusal.code, wire::ProtocolErrorCode::Conflict));
    }

    // ---- interrupted replay resumes the identical persisted identities ----

    #[test]
    fn interrupted_resumption_resumes_the_persisted_bootstrap_ids() {
        let binding = drive_binding();
        let ids = bootstrap();
        let accepted = preview_json(
            &ids,
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &ids);

        // Interrupted after the binding create: the recognized record is
        // resumed and the very same identities finish the initialization.
        let resumable = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record.clone()),
        );
        let plan = plan_resumption(&binding, &accepted, &resumable, false, true, false).unwrap();
        assert!(plan.initialize_head);
        assert!(
            !plan.create_binding,
            "the recognized binding is never rewritten"
        );
        assert_eq!(plan.reviewed.bootstrap, ids);
        assert_eq!(plan.reviewed.root_item_id, root_item());
        assert_eq!(
            plan.mutations(),
            vec!["capability_probe", "initialize_head"]
        );
        // The normal dispatch path recognizes the very same interrupted
        // bootstrap and reuses the same identities.
        let retry = plan_dispatch(&binding, &accepted, &resumable, true, false).unwrap();
        assert!(retry.initialize_head);
        assert_eq!(retry.reviewed.bootstrap, ids);
        assert!(!retry.create_binding);

        // An existing valid HEAD attaches without reinitialization.
        let committed = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: Some(record),
            },
        );
        let plan = plan_resumption(&binding, &accepted, &committed, true, true, false).unwrap();
        assert!(!plan.initialize_head);
        assert_eq!(plan.mutations(), vec!["capability_probe"]);

        // A lost established workspace is never initialized over.
        let gone = preview_json(
            &ids,
            "writable",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        let refusal = plan_resumption(
            &binding,
            &gone,
            &observed(wire::Visibility::Private, WorkspaceState::Enable),
            false,
            true,
            false,
        )
        .unwrap_err();
        assert!(matches!(refusal.code, wire::ProtocolErrorCode::Conflict));
    }

    #[test]
    fn authorless_legacy_bootstrap_is_rejected_before_any_probe() {
        let binding = drive_binding();
        let mut ids = bootstrap();
        ids.author_device_id = None;
        let accepted = preview_json(
            &ids,
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let fresh = observed(wire::Visibility::Private, WorkspaceState::Enable);
        assert_eq!(
            plan_dispatch(&binding, &accepted, &fresh, false, false)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::UnsupportedFormat
        );
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &ids);
        let interrupted = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        for failure in [
            plan_dispatch(&binding, &accepted, &interrupted, false, false).unwrap_err(),
            plan_resumption(&binding, &accepted, &interrupted, false, false, false).unwrap_err(),
        ] {
            assert_eq!(failure.code, wire::ProtocolErrorCode::UnsupportedFormat);
        }

        // The author-bearing form remains resumable and produces the normal
        // probe + initialization plan; it is a separate format case.
        let authored = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let interrupted = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        assert_eq!(
            plan_resumption(&binding, &authored, &interrupted, false, false, false)
                .unwrap()
                .mutations(),
            vec!["capability_probe", "initialize_head"]
        );
    }

    #[test]
    fn pending_enable_requires_its_exact_head_but_completed_sync_may_advance() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let exact = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: Some(record.clone()),
            },
        );
        assert!(
            plan_resumption(&binding, &accepted, &exact, false, true, false)
                .unwrap()
                .initialize_head
        );

        let mut advanced = established_head();
        advanced.commit_id = hfdrive_core::ids::CommitId::new();
        advanced.generation = GenerationId::new();
        let advanced = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: advanced,
                binding: Some(record),
            },
        );
        assert!(matches!(
            plan_resumption(&binding, &accepted, &advanced, false, true, false)
                .unwrap_err()
                .code,
            wire::ProtocolErrorCode::PreviewChanged
        ));
        let completed = plan_resumption(&binding, &accepted, &advanced, true, true, false).unwrap();
        assert!(!completed.initialize_head);
    }

    #[test]
    fn established_attach_interrupted_before_first_apply_never_reinitializes_after_namespace_loss()
    {
        let binding = drive_binding();
        // The original review attached to an established workspace. A later
        // connected re-review observes namespace loss and replaces only the
        // namespace-derived enable/HEAD evidence; the separately persisted
        // established identity remains true. No Applied baseline exists yet.
        let mut accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        accepted["enable"] = serde_json::Value::Bool(true);
        accepted["head_generation"] = serde_json::Value::Null;
        accepted["head_commit_id"] = serde_json::Value::Null;
        assert_eq!(
            accepted.get("established"),
            Some(&serde_json::Value::Bool(true))
        );
        let missing = observed(wire::Visibility::Private, WorkspaceState::Enable);

        // Without the independent identity this exact shape authorizes a
        // binding create, probe and initial HEAD. It must instead produce no
        // dispatch at all: zero remote writes, even with no first Applied row.
        let refusal = plan_resumption(&binding, &accepted, &missing, false, true, false)
            .expect_err("an established attachment is never reinitialized");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
        let refusal = plan_dispatch(&binding, &accepted, &missing, true, false)
            .expect_err("fresh dispatch cannot bypass established identity either");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
    }

    #[test]
    fn reviewed_binding_disappearance_is_rejected_before_any_put() {
        let binding = drive_binding();
        let mut accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        accepted["binding_observed"] = serde_json::Value::Bool(true);
        // HEAD is unchanged; only the previously reviewed binding is absent.
        // Neither dispatch path may reinterpret that as a binding-free review.
        let missing = observed(
            wire::Visibility::Private,
            WorkspaceState::Established {
                head: established_head(),
                binding: None,
            },
        );
        for error in [
            plan_dispatch(&binding, &accepted, &missing, false, false).unwrap_err(),
            plan_resumption(&binding, &accepted, &missing, true, false, false).unwrap_err(),
        ] {
            assert_eq!(error.code, wire::ProtocolErrorCode::PreviewChanged);
        }
    }

    // ---- changed inventory requires review ----

    #[test]
    fn changed_ordinary_inventory_requires_review() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let mut drifted = observed(wire::Visibility::Private, WorkspaceState::Enable);
        drifted.fingerprint = "different".to_owned();
        let refusal = plan_dispatch(&binding, &accepted, &drifted, true, false).unwrap_err();
        assert!(matches!(
            refusal.code,
            wire::ProtocolErrorCode::PreviewChanged
        ));
    }

    // ---- dispatch probe evidence is never review evidence ----

    #[test]
    fn dispatch_probe_evidence_is_not_review_evidence() {
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let mut recorded = accepted.clone();
        recorded["evidence_fingerprint"] = serde_json::json!("dispatch-probe-evidence");
        recorded["evidence_generation"] = serde_json::json!(7);
        assert_eq!(reviewed_input_change(&accepted, &recorded), None);

        let mut inventory = accepted.clone();
        inventory["ordinary_inventory_fingerprint"] = serde_json::json!("changed");
        assert_eq!(
            reviewed_input_change(&accepted, &inventory),
            Some("ordinary_inventory_fingerprint")
        );

        let mut plan = accepted.clone();
        plan["entries"] = serde_json::json!([{ "relative_path": "new.txt" }]);
        assert_eq!(reviewed_input_change(&accepted, &plan), Some("entries"));
    }

    #[test]
    fn finalized_writable_replay_requires_its_confirmed_binding() {
        let binding = drive_binding();
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        // This is the exact older accepted shape: binding_observed was false
        // when Enable began. Registry finalization is nevertheless proof that
        // dispatch confirmed the binding, so absence cannot authorize writes.
        for missing in [
            observed(wire::Visibility::Private, WorkspaceState::Enable),
            observed(
                wire::Visibility::Private,
                WorkspaceState::Established {
                    head: established_head(),
                    binding: None,
                },
            ),
        ] {
            let refusal = plan_resumption(&binding, &accepted, &missing, false, false, false)
                .expect_err("missing confirmed binding stops replay before any mutation");
            assert_eq!(refusal.code, wire::ProtocolErrorCode::PreviewChanged);
        }
    }

    #[test]
    fn refreshed_binding_confirmation_survives_consent_and_blocks_recreation() {
        let binding = drive_binding();
        let mut accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        accepted["binding_observed"] = serde_json::Value::Bool(false);
        accepted["binding_confirmed"] = serde_json::Value::Bool(true);
        let missing = observed(wire::Visibility::Private, WorkspaceState::Enable);
        let refusal = plan_dispatch(&binding, &accepted, &missing, false, false)
            .expect_err("confirmed ownership is independent of the old consent bit");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::PreviewChanged);
        let refusal = plan_resumption(&binding, &accepted, &missing, false, false, false)
            .expect_err("a retry after registry confirmation performs no writes");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::PreviewChanged);
    }

    #[test]
    fn guarded_refresh_accepts_only_the_same_enable_binding_transition() {
        let accepted = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        let mut own_binding = accepted.clone();
        own_binding["binding_observed"] = serde_json::Value::Bool(true);
        assert_eq!(reviewed_input_change(&accepted, &own_binding), None);

        let mut other_winner = own_binding.clone();
        other_winner["bootstrap"] = serde_json::to_value(other_bootstrap()).unwrap();
        assert_eq!(
            reviewed_input_change(&accepted, &other_winner),
            Some("bootstrap")
        );
        let mut disappeared = accepted.clone();
        disappeared["binding_observed"] = serde_json::Value::Bool(true);
        assert_eq!(
            reviewed_input_change(&disappeared, &accepted),
            Some("binding_observed")
        );
        let mut established = accepted.clone();
        established["enable"] = serde_json::Value::Bool(false);
        established["established"] = serde_json::Value::Bool(true);
        established["head_generation"] =
            serde_json::json!(bootstrap().generation().unwrap().to_string());
        established["head_commit_id"] =
            serde_json::json!(bootstrap().commit().unwrap().to_string());
        assert_eq!(
            reviewed_input_change(&established, &own_binding),
            Some("enable")
        );

        let binding = drive_binding();
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        let plan = plan_dispatch(&binding, &accepted, &live, false, false).unwrap();
        assert!(!plan.create_binding);
        assert!(plan.initialize_head);
    }

    #[test]
    fn dispatched_identity_and_retained_head_evidence_block_initialization() {
        let binding = drive_binding();
        let mut dispatched = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        dispatched["binding_dispatched"] = serde_json::Value::Bool(true);
        let missing = observed(wire::Visibility::Private, WorkspaceState::Enable);
        let refusal = plan_dispatch(&binding, &dispatched, &missing, false, false)
            .expect_err("a dispatched identity is never replaced by a second create");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::PreviewChanged);

        let record = WorkspaceBindingRecord::new(&binding, root_item(), &bootstrap());
        let established = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            false,
            established_head_ids(),
            FINGERPRINT,
        );
        let head_lost = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        let refusal = plan_dispatch(&binding, &established, &head_lost, false, false)
            .expect_err("retained HEAD evidence makes later HEAD loss non-initializable");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
    }

    #[test]
    fn definitive_binding_rejection_can_retry_same_identity() {
        let binding = drive_binding();
        let mut rejected = preview_json(
            &bootstrap(),
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        rejected["binding_dispatched"] = serde_json::Value::Bool(true);
        rejected["binding_create_rejected"] = serde_json::Value::Bool(true);
        rejected["binding_create_unanswered"] = serde_json::Value::Bool(false);
        let missing = observed(wire::Visibility::Private, WorkspaceState::Enable);
        let plan = plan_dispatch(&binding, &rejected, &missing, false, false)
            .expect("proven non-creation permits a fresh guarded create");
        assert!(plan.create_binding);
        assert!(plan.initialize_head);
        assert_eq!(plan.reviewed.bootstrap, bootstrap());
    }

    #[test]
    fn shared_bootstrap_does_not_share_device_probe_keys() {
        let binding = drive_binding();
        let ids = bootstrap();
        let record = WorkspaceBindingRecord::new(&binding, root_item(), &ids);
        let live = observed(
            wire::Visibility::Private,
            WorkspaceState::ResumableBootstrap(record),
        );
        let first_id = GenerationId::new();
        let second_id = GenerationId::new();
        let mut first = preview_json(
            &ids,
            "writable",
            wire::Visibility::Private,
            true,
            None,
            FINGERPRINT,
        );
        first["probe_run_id"] = serde_json::json!(first_id.to_string());
        let mut second = first.clone();
        second["probe_run_id"] = serde_json::json!(second_id.to_string());

        let first_plan = plan_dispatch(&binding, &first, &live, false, false).unwrap();
        let second_plan = plan_dispatch(&binding, &second, &live, false, false).unwrap();
        assert_eq!(
            first_plan.reviewed.bootstrap,
            second_plan.reviewed.bootstrap
        );
        assert_eq!(first_plan.probe_run, Some(first_id));
        assert_eq!(second_plan.probe_run, Some(second_id));
        assert_ne!(first_plan.probe_run, second_plan.probe_run);
    }
}
