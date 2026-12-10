//! One safe recovery operation: rebind a setup reservation's protected
//! publication candidate onto an existing connected drive.
//!
//! `repair_storage` never creates, initializes or deletes remote state. It
//! loads the source reservation's protected pair with its original entropy
//! and context, moves the zeroizing pair into a record bound to the target's
//! existing protection context under a distinct record name, validates that
//! candidate against the target's existing managed `HEAD`/workspace, and runs
//! the required storage check for the target binding. Only a fully proven
//! candidate is committed: the credential reference and the fresh capability
//! evidence land in one guarded account transaction. The live runtime is
//! quiesced in memory around the commit (the user's durable pause flag is
//! never rewritten), drained from its old cached binding and reconnected on
//! the same root, and the connection's current durable pause intent — read
//! fresh under the admission lease, never captured before the installation —
//! is restored. A distinct source setup reservation, its records and its
//! evidence are never modified; neither plaintext nor ciphertext ever leaves
//! this module's zeroizing buffers.

use std::future::Future;

use hfdrive_core::ids::{AccountKey, ConnectionId, GenerationId, ItemId, OperationId};
use hfdrive_core::storage::DriveBinding;
use hfdrive_protocol as wire;
use hfdrive_publication::SupplementalCredentialRecord;
use hfdrive_publication::probe::{ProbeMode, ProbeReport, ProbeRequest};
use hfdrive_state::{ConnectionMode, CredentialRef, SetupRecord, SetupStatus};
use hfdrive_windows::credentials::{CredentialStore, RecordName};

use crate::Provider;
use crate::operations::{error, internal};
use crate::storage::invalid;

/// The durable outcome of a committed repair. The wire result adds the live
/// status projection; nothing here is secret.
#[derive(Debug)]
pub(crate) struct RepairOutcome {
    pub(crate) connection_id: ConnectionId,
    /// True only when the runtime refresh left an active authenticated
    /// binding; a committed repair whose refresh failed is honestly false.
    pub(crate) repaired: bool,
    pub(crate) run_id: GenerationId,
    pub(crate) report_path: Option<String>,
}

/// One storage-check run's non-secret evidence artifacts.
pub(crate) struct ProbeRunOutcome {
    pub(crate) report: ProbeReport,
    pub(crate) report_path: String,
    /// Live bucket visibility observed by the same verification pass.
    pub(crate) public: bool,
}

pub(crate) struct RepairVerification<'a> {
    pub(crate) root_item_id: ItemId,
    pub(crate) visibility_revision: u64,
    pub(crate) probe: &'a ProbeRequest,
}

#[cfg(test)]
tokio::task_local! {
    /// Task-scoped candidate denial immediately after the real native Public
    /// observation, before any S3 request. This keeps the ordering regression
    /// deterministic without process-global state or live storage.
    static DENY_CANDIDATE_AFTER_VISIBILITY: ();
}

#[cfg(test)]
pub(crate) async fn deny_candidate_after_visibility<F: Future>(future: F) -> F::Output {
    DENY_CANDIDATE_AFTER_VISIBILITY.scope((), future).await
}

/// Everything the remote-touching verification step needs to prove a staged
/// candidate against the target's existing workspace.
pub(crate) trait RepairVerifier: Send + Sync {
    /// Validates the staged candidate against the target's existing managed
    /// `HEAD`/workspace and runs the required storage check for the target
    /// binding. Never initializes and never deletes: an absent, unreadable or
    /// mismatched `HEAD` is an error.
    fn verify(
        &self,
        guard: &crate::sync::registry::AdmissionGuard,
        candidate: &SupplementalCredentialRecord,
        profile: &hfdrive_auth::AccountProfile,
        target: &hfdrive_state::ConnectionRecord,
        verification: RepairVerification<'_>,
    ) -> impl Future<Output = Result<ProbeRunOutcome, wire::ProtocolError>> + Send;
}

/// Owned durable inputs for the single repair commit. The runtime seam owns
/// its future directly; no closure returns an opaque future through the trait.
pub(crate) struct StorageRepairCommit {
    connection_id: ConnectionId,
    expected_ref: Option<CredentialRef>,
    credential_ref: CredentialRef,
    probe_evidence: serde_json::Value,
    expected_staged_operation: Option<OperationId>,
}

/// The runtime coordination seam: quiesce before the credential commit, then
/// one refresh that drains the old cached binding, reconnects the same root
/// and restores the connection's current durable pause intent, then — for an
/// aborted commit or an inactive refresh result — the pause-restore alone.
pub(crate) trait RepairRuntime: Send + Sync {
    /// Pauses dispatch in memory and waits for the in-flight drive round;
    /// the durable pause flag and observation are untouched.
    fn quiesce(
        &self,
        account: AccountKey,
        connection: ConnectionId,
        _guard: &crate::sync::registry::AdmissionGuard,
    ) -> impl Future<Output = Result<(), wire::ProtocolError>> + Send;

    /// Persists the verification pass's live bucket observation after the
    /// writer has quiesced. Public always lacks repair-time history consent,
    /// so the same durable visibility gate blocks later Resume and restart.
    fn record_visibility(
        &self,
        _guard: &crate::sync::registry::AdmissionGuard,
        account: AccountKey,
        state: &hfdrive_state::StateStore,
        connection: ConnectionId,
        public: bool,
        expected_revision: u64,
    ) -> impl Future<Output = Result<(), wire::ProtocolError>> + Send {
        let _ = account;
        async move {
            state
                .record_connected_visibility_if(
                    connection,
                    public,
                    expected_revision,
                    false,
                    || true,
                )
                .await
                .map_err(crate::operations::state_error)?;
            Ok(())
        }
    }

    /// Runs the durable credential/registry commit under the reserved
    /// account's admission. The future is not polled until after the
    /// post-quiesce account check, so a displaced request cannot change A's
    /// durable row. The nested result preserves the state error needed for
    /// uncertain-commit handling.
    fn commit_under_admission(
        &self,
        _guard: &crate::sync::registry::AdmissionGuard,
        account: AccountKey,
        state: &hfdrive_state::StateStore,
        commit: StorageRepairCommit,
    ) -> impl Future<
        Output = Result<
            Result<Option<SetupRecord>, hfdrive_state::StateError>,
            wire::ProtocolError,
        >,
    > + Send {
        let _ = account;
        async move {
            Ok(match commit.expected_staged_operation {
                Some(operation) => {
                    state
                        .commit_staged_storage_repair_if(
                            commit.connection_id,
                            commit.expected_ref,
                            commit.credential_ref,
                            commit.probe_evidence,
                            operation,
                            || true,
                        )
                        .await
                }
                None => {
                    state
                        .commit_storage_repair_if(
                            commit.connection_id,
                            commit.expected_ref,
                            commit.credential_ref,
                            commit.probe_evidence,
                            || true,
                        )
                        .await
                }
            })
        }
    }

    /// Drains the old cached remote services, reconnects the same
    /// binding/root with services freshly loaded from durable state, and
    /// restores the connection's current durable pause intent — read fresh
    /// under the same admission lease as the installation, never a value
    /// captured before it, so a pause or resume committed while the repair
    /// ran is honored — all inside one engine admission, so the installation
    /// is never left racing a sign-out between its reconnect and its resume.
    /// `Ok(true)` reports an active authenticated binding.
    fn refresh(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        connection: ConnectionId,
        guard: &crate::sync::registry::AdmissionGuard,
    ) -> impl Future<Output = Result<bool, wire::ProtocolError>> + Send;

    /// Restores the connection's current durable pause intent in memory after
    /// an aborted commit or an inactive refresh result (nothing new is
    /// installed on those paths): the intent is read fresh under the same
    /// admission lease as the restore, never from a capture made before it.
    fn restore_pause(
        &self,
        account: AccountKey,
        connection: ConnectionId,
        guard: &crate::sync::registry::AdmissionGuard,
    ) -> impl Future<Output = Result<(), wire::ProtocolError>> + Send;
}

/// The non-remote inputs of one repair.
pub(crate) struct RepairInputs<'a> {
    pub(crate) profile: &'a hfdrive_auth::AccountProfile,
    pub(crate) state: &'a hfdrive_state::StateStore,
    pub(crate) paths: &'a hfdrive_state::StatePaths,
    /// The request's own admission, captured once at request entry and
    /// carried through the refresh and every failure cleanup: a repair
    /// revoked mid-flight leaves the runtime paused instead of unpausing it
    /// under a newer revision.
    pub(crate) guard: crate::sync::registry::AdmissionGuard,
}

/// One protected candidate, deleted only after a known uncommitted attempt.
/// Account adoption precedes the control mirror: a mirror failure must never
/// delete a record the durable connection already references. Uncertain
/// adoption retains the protected record rather than risking a dangling ref.
struct StagedRecord<'a> {
    store: &'a CredentialStore,
    name: RecordName,
    adopted: bool,
}

impl<'a> StagedRecord<'a> {
    fn new(store: &'a CredentialStore, name: RecordName) -> Self {
        Self {
            store,
            name,
            adopted: false,
        }
    }
    fn reference(&self) -> CredentialRef {
        CredentialRef(self.name.as_str().to_owned())
    }
}

impl Drop for StagedRecord<'_> {
    fn drop(&mut self) {
        if !self.adopted {
            let _ = self.store.delete_record(&self.name);
        }
    }
}

/// Executes one `repair_storage` mutation end to end, minus the wire status
/// projection. Generic over the two remote-touching seams so every refusal,
/// preservation and ordering rule is testable without live storage.
pub(crate) async fn execute_storage_repair<V, R>(
    inputs: &RepairInputs<'_>,
    verifier: &V,
    runtime: &R,
    request: wire::RepairStorageRequest,
) -> Result<RepairOutcome, wire::ProtocolError>
where
    V: RepairVerifier,
    R: RepairRuntime,
{
    let profile = inputs.profile;
    let target_id = ConnectionId::from_uuid(request.connection_id)
        .map_err(|_| invalid("A nonzero connection identifier is required"))?;
    let source_id = ConnectionId::from_uuid(request.credentials_from_connection_id)
        .map_err(|_| invalid("A nonzero credential source identifier is required"))?;
    let requested_staging_operation = request
        .staging_operation_id
        .map(|operation| {
            OperationId::from_uuid(operation)
                .map_err(|_| invalid("A nonzero staging operation identifier is required"))
        })
        .transpose()?;
    if requested_staging_operation.is_some() && source_id != target_id {
        return Err(invalid(
            "A staging operation identifier is valid only for a self-source repair",
        ));
    }
    // The target may be its own source. Repair's explicit consent authorizes
    // staging that already protected candidate, verifying the existing target
    // workspace and running a fresh full probe; no overlapping second drive or
    // pre-seeded source evidence is needed.
    let account = inputs
        .state
        .open_account(profile.account_key)
        .await
        .map_err(crate::operations::state_error)?;
    let credentials_dir = inputs.paths.account(profile.account_key).credentials();

    // ---- target: one persisted connected connection of the signed-in account ----
    let target = account
        .get_connection(target_id)
        .await
        .map_err(crate::operations::state_error)?
        .ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The connection does not exist for this account",
            )
        })?;
    if target.account_key != profile.account_key {
        return Err(error(
            wire::ProtocolErrorCode::PermissionDenied,
            "The connection belongs to a different account",
        ));
    }
    if target.mode == ConnectionMode::ReadOnly {
        return Err(error(
            wire::ProtocolErrorCode::ReadOnly,
            "Storage repair requires a writable connection",
        ));
    }
    let target_setup = inputs
        .state
        .get_setup_by_connection(target_id)
        .await
        .map_err(crate::operations::state_error)?
        .ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The connection has no durable setup reservation",
            )
        })?;
    if target_setup.status != SetupStatus::Connected {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The connection's setup journal is not connected",
        ));
    }
    if target_setup.account_key != profile.account_key || target_setup.binding != target.binding {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The setup journal does not match the existing connection",
        ));
    }
    let root_item_id = target
        .config_json
        .get("root_item_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<ItemId>().ok())
        .ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "The connection's durable root item identity is missing",
            )
        })?;

    let visibility_revision = target_setup
        .preview_json
        .as_ref()
        .and_then(|preview| preview.get("visibility_revision"))
        .and_then(serde_json::Value::as_u64)
        .into_iter()
        .chain(
            target
                .config_json
                .get("visibility_revision")
                .and_then(serde_json::Value::as_u64),
        )
        .max()
        .unwrap_or(0);

    // ---- source: one setup reservation of the same account and bucket ----
    let source_setup = inputs
        .state
        .get_setup_by_connection(source_id)
        .await
        .map_err(crate::operations::state_error)?
        .ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The credential source reservation does not exist",
            )
        })?;
    if source_setup.account_key != profile.account_key {
        return Err(error(
            wire::ProtocolErrorCode::PermissionDenied,
            "The credential source belongs to a different account",
        ));
    }
    if !matches!(
        source_setup.status,
        SetupStatus::Active | SetupStatus::Connected
    ) {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The credential source reservation is no longer available",
        ));
    }
    let source_bucket = &source_setup.binding.bucket;
    let target_bucket = &target.binding.bucket;
    // Stable server-side identity only; display names never match anything.
    if source_bucket.bucket_id != target_bucket.bucket_id
        || source_bucket.owner_id != target_bucket.owner_id
        || source_bucket.owner_kind != target_bucket.owner_kind
    {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The credential source is bound to a different bucket or owner",
        ));
    }

    // ---- the source pair, loaded with its original entropy and context ----
    // A connected target may stage a brand-new pair through the shipped
    // set_publication_credentials command. That pending reference is repair
    // input only: the connection and ordinary replay stay on the old pair
    // until the fresh probe and guarded commit below succeed.
    let pending_target = if source_id == target_id && source_setup.status == SetupStatus::Connected
    {
        inputs
            .state
            .pending_storage_repair_credentials(target_setup.setup_id)
            .await
            .map_err(crate::operations::state_error)?
    } else {
        None
    };
    // The caller's staging identity is part of the candidate lookup itself,
    // not merely a commit-time fence. A may never verify whichever pair B
    // staged later, and a missing/consumed slot never falls back to the
    // installed credential pair.
    let expected_staged_operation = match (requested_staging_operation, pending_target.as_ref()) {
        (Some(requested), Some((pending, _))) if requested == *pending => Some(requested),
        (Some(_), _) => {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The caller's staged credential operation is no longer pending; nothing was verified or committed",
            ));
        }
        (None, Some(_)) => {
            return Err(error(
                wire::ProtocolErrorCode::InvalidRequest,
                "A self-source repair with pending credentials requires the caller's staging operation identifier",
            ));
        }
        (None, None) => None,
    };
    let source_ref = match (expected_staged_operation, pending_target) {
        (Some(_), Some((_, reference))) => reference,
        (None, None) => source_setup.credential_ref.clone().ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The credential source has no stored publication credentials",
            )
        })?,
        _ => unreachable!("the staged operation and pending slot were matched above"),
    };
    let store = CredentialStore::open(credentials_dir.to_path_buf()).map_err(|_| internal())?;
    let source_context = protection_context(&source_setup.binding, profile, source_id)?;
    let source_entropy = source_context
        .entropy(*source_id.as_uuid())
        .map_err(|_| internal())?;
    let source_name = RecordName::new(&source_ref.0).map_err(|_| internal())?;
    let plaintext = store
        .load_record(&source_name, Some(&source_entropy))
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::NotFound,
                "The credential source has no usable protected credentials",
            )
        })?;
    let source_record = SupplementalCredentialRecord::decode(plaintext.expose()).map_err(|_| {
        error(
            wire::ProtocolErrorCode::NotFound,
            "The credential source has no usable protected credentials",
        )
    })?;
    drop(plaintext);
    source_record
        .validate_context(&source_context)
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "The source credential record is bound to different storage",
            )
        })?;

    // ---- stage the pair under the target's existing protection context ----
    let target_context = protection_context(&target.binding, profile, target_id)?;
    let target_entropy = target_context
        .entropy(*target_id.as_uuid())
        .map_err(|_| internal())?;
    let candidate = source_record.rebind(target_context);
    let encoded = candidate.encode().map_err(|_| internal())?;
    let mut staged = StagedRecord::new(
        &store,
        RecordName::new(&format!("s3-repair-{}", request.operation_id)).map_err(|_| internal())?,
    );
    store
        .save_record(&staged.name, encoded.as_slice(), Some(&target_entropy))
        .map_err(|_| internal())?;
    drop(encoded);
    let staged_ref = staged.reference();

    // ---- validate the candidate and run the required storage check ----
    let run_id = GenerationId::new();
    let probe = ProbeRequest {
        run_id,
        connection_id: target_id,
        setup_id: Some(target_setup.setup_id),
        mode: ProbeMode::Full,
        staging_dir: inputs
            .paths
            .account(profile.account_key)
            .drive(target.binding.workspace_id)
            .base()
            .join("probe"),
    };
    let run = verifier
        .verify(
            &inputs.guard,
            &candidate,
            profile,
            &target,
            RepairVerification {
                root_item_id,
                visibility_revision,
                probe: &probe,
            },
        )
        .await?;
    drop(candidate);
    // No old report is relabeled and no capability is taken on trust: only
    // what this fresh run just proved against the target binding is committed.
    let evidence = serde_json::to_value(&run.report).map_err(|_| internal())?;
    if !crate::setup::probe_proves_writable(&evidence, target_id) {
        return Err(error(
            wire::ProtocolErrorCode::PermissionDenied,
            "The candidate credentials did not pass the required storage check for this connection; existing storage access was preserved",
        ));
    }
    if run.report.connection_id != target_id || run.report.run_id != *probe.run_id.as_uuid() {
        return Err(internal());
    }

    // Quiesce dispatch in memory around the commit; the durable pause flag is
    // never rewritten. Every abort below restores the connection's current
    // durable pause intent in memory — and only while the repair's own
    // admission is still current: a repair revoked mid-flight leaves the
    // runtime paused instead of unpausing it under a newer revision.
    let repair_guard = inputs.guard.clone();
    // The request's own admission is checked immediately before the quiesce
    // effect: a same-account re-login during the verification or the
    // engine-lock wait must never let an obsolete repair pause the current
    // runtime.
    if !repair_guard.is_admitted() {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "The active account changed while the request was running; retry from the active account",
        ));
    }
    runtime
        .quiesce(profile.account_key, target_id, &repair_guard)
        .await?;
    if let Err(failure) = runtime
        .record_visibility(
            &inputs.guard,
            profile.account_key,
            inputs.state,
            target_id,
            run.public,
            visibility_revision,
        )
        .await
    {
        if repair_guard.is_admitted() {
            runtime
                .restore_pause(profile.account_key, target_id, &repair_guard)
                .await?;
        }
        return Err(failure);
    }
    let committed = runtime
        .commit_under_admission(
            &inputs.guard,
            profile.account_key,
            inputs.state,
            StorageRepairCommit {
                connection_id: target_id,
                expected_ref: target.s3_ref,
                credential_ref: staged_ref,
                probe_evidence: evidence,
                expected_staged_operation,
            },
        )
        .await?;
    match committed {
        Ok(Some(_)) => {
            // The guarded commit adopted the staged record; it is now the
            // connection's durable supplemental credential record.
            staged.adopted = true;
        }
        Ok(None) => {
            if repair_guard.is_admitted() {
                runtime
                    .restore_pause(profile.account_key, target_id, &repair_guard)
                    .await?;
            }
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The connection's storage credentials changed during the repair; nothing was committed",
            ));
        }
        Err(state) => {
            // The account transaction may have committed before its control
            // mirror failed. Delete only when a readable durable row proves
            // this candidate was not adopted.
            staged.adopted = match account.get_connection(target_id).await {
                Ok(Some(current)) => current
                    .s3_ref
                    .as_ref()
                    .is_some_and(|reference| reference.0 == staged.name.as_str()),
                Ok(None) | Err(_) => true,
            };
            if repair_guard.is_admitted() {
                runtime
                    .restore_pause(profile.account_key, target_id, &repair_guard)
                    .await?;
            }
            return Err(crate::operations::state_error(state));
        }
    }

    // ---- drain the old cached binding, reconnect the same root and restore
    //      the current durable pause intent: one engine admission ----
    let repaired = match runtime.refresh(profile, target_id, &repair_guard).await {
        Ok(true) => true,
        Ok(false) => {
            // An inactive refresh result (a temporarily missing root or
            // folder) still owes the quiesced runtime its pause restore: it
            // must never stay paused in memory behind this result while the
            // durable setting is unpaused.
            if repair_guard.is_admitted() {
                runtime
                    .restore_pause(profile.account_key, target_id, &repair_guard)
                    .await?;
            }
            false
        }
        Err(failure) => {
            // Public history consent is a successful post-commit safety outcome,
            // not a failed credential refresh. The new credential and consumed
            // staging slot stay committed, the writer remains release-blocked,
            // and the caller still receives the probe receipt.
            let consent_blocked = account
                .get_connection(target_id)
                .await
                .ok()
                .flatten()
                .is_some_and(|record| crate::storage::public_consent_outstanding(&record));
            if consent_blocked {
                return Ok(RepairOutcome {
                    connection_id: target_id,
                    repaired: false,
                    run_id,
                    report_path: Some(run.report_path),
                });
            }
            tracing::warn!(
                connection = %target_id,
                reason = failure.message.as_str(),
                "storage repair committed but the runtime refresh failed; the connection stays recoverable"
            );
            if repair_guard.is_admitted() {
                runtime
                    .restore_pause(profile.account_key, target_id, &repair_guard)
                    .await?;
            }
            return Ok(RepairOutcome {
                connection_id: target_id,
                repaired: false,
                run_id,
                report_path: Some(run.report_path),
            });
        }
    };
    Ok(RepairOutcome {
        connection_id: target_id,
        repaired,
        run_id,
        report_path: Some(run.report_path),
    })
}

/// Candidate proof comes only from the fresh target verification and full
/// probe below. No historical source report is relabeled onto the target.
/// The exact protection context the stored record must carry: stable binding
/// identity plus the connection identity, never display locators.
fn protection_context(
    binding: &DriveBinding,
    profile: &hfdrive_auth::AccountProfile,
    connection: ConnectionId,
) -> Result<wire::PublicationProtectionContext, wire::ProtocolError> {
    let identity = hfdrive_publication::AccountIdentity {
        issuer: &profile.issuer,
        subject: &profile.subject,
    };
    hfdrive_publication::PublicationBinding::new(binding, &identity)
        .map(|publication| publication.protection_context(*connection.as_uuid()))
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "The storage binding does not match the signed-in identity",
            )
        })
}

/// Maps candidate-verification failures without ever initializing a
/// workspace or inferring deletion.
fn verify_failure(value: hfdrive_publication::PublicationError) -> wire::ProtocolError {
    use hfdrive_publication::PublicationError as P;
    match value {
        P::Absent => error(
            wire::ProtocolErrorCode::NotFound,
            "The existing remote workspace has no readable HEAD; storage repair never initializes or deletes",
        ),
        P::UnsupportedFormat => error(
            wire::ProtocolErrorCode::UnsupportedFormat,
            "The existing remote workspace uses an unsupported managed format",
        ),
        P::BindingMismatch => error(
            wire::ProtocolErrorCode::Conflict,
            "The candidate credentials do not read this connection's existing workspace",
        ),
        P::PermissionDenied => error(
            wire::ProtocolErrorCode::PermissionDenied,
            "The candidate credentials were denied access to the existing workspace",
        ),
        P::NeedsSignIn => error(
            wire::ProtocolErrorCode::NeedsSignIn,
            "Native authorization must be renewed before storage repair",
        ),
        P::Transport | P::SearchIncomplete => error(
            wire::ProtocolErrorCode::Timeout,
            "The existing workspace could not be read; nothing was changed",
        ),
        P::Cancelled => error(
            wire::ProtocolErrorCode::Cancelled,
            "Storage repair was cancelled before any credential change",
        ),
        other => crate::storage::remote_failure(other.into()),
    }
}

impl Provider {
    /// `repair_storage`: rebinds a source setup reservation's protected
    /// publication candidate onto one existing connected drive and returns
    /// the repaired connection's honest status plus the fresh probe/report
    /// identity. No secret appears in the request or the result.
    pub(crate) async fn repair_storage(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        request: wire::RepairStorageRequest,
    ) -> Result<wire::RepairStorageResult, wire::ProtocolError> {
        // Keep the operation's original reservation through verification,
        // commit, runtime installation and every pause restore.
        self.require_active_account(profile.account_key)?;
        // The request's own admission is captured once at request entry and
        // carried through the commit, runtime installation and every pause
        // restore.
        let inputs = RepairInputs {
            profile,
            state: self.state.as_ref(),
            paths: &self.paths,
            guard: self.admission_guard(profile.account_key),
        };
        let outcome = execute_storage_repair(&inputs, self, self, request).await?;
        let status = self.connection_status(outcome.connection_id).await?;
        Ok(wire::RepairStorageResult {
            connection_id: *outcome.connection_id.as_uuid(),
            repaired: outcome.repaired,
            run_id: *outcome.run_id.as_uuid(),
            report_path: outcome.report_path,
            status,
        })
    }

    /// Drains the target's stale remote services, reconnects its existing
    /// root with services freshly built from the durable post-repair state,
    /// and restores the connection's current durable pause intent, read fresh
    /// under the admission lease. `Ok(true)` reports an active authenticated
    /// binding.
    pub(crate) async fn refresh_connection_runtime(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        connection: ConnectionId,
        guard: &crate::sync::registry::AdmissionGuard,
    ) -> Result<bool, wire::ProtocolError> {
        self.require_active_account(profile.account_key)?;
        let Some(engine) = &self.engine else {
            return Ok(false);
        };
        let record = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The connection does not exist for this account",
                )
            })?;
        let restored = crate::sync::registry::restore_all_account_connections(
            &self.state,
            std::slice::from_ref(&record),
            self.paths.base(),
            &self.user_sid,
        )
        .await
        .map_err(|_| {
            error(
                wire::ProtocolErrorCode::Conflict,
                "A persisted connection could not be restored safely",
            )
        })?;
        let Some(entry) = restored.into_iter().next() else {
            // The durable binding remains recoverable, but its folder/volume
            // is currently absent. No runtime or registration was changed
            // here; the executor restores the quiesced runtime's pause intent
            // for this inactive result.
            return Ok(false);
        };
        // Every engine admission participates in sign-out: the reserved
        // account's admission lease is required immediately before the runtime
        // is reconnected and retained through the pause-restore resume below,
        // so a concurrent sign-out drains only after this refresh completes —
        // never between the reconnect and the resume — and no runtime survives
        // it. The reserved account is revalidated at the same boundary and
        // again before the resume: an account switch anywhere in this span
        // makes the request obsolete before it can touch a newer account's
        // engine, and the switch drains this just-installed runtime on its
        // own takeover.
        #[cfg(test)]
        {
            // A deterministic lease-wait boundary: the first durable record
            // has been restored, but no post-lease credential reload or
            // transport construction has happened yet.
            self.hold_test_gate(&self.reservation_gate).await;
        }
        self.require_active_account(profile.account_key)?;
        let _engine_account = self
            .ensure_engine_account(engine, profile.account_key)
            .await?;
        // Validation evidence is complete and no engine effect has happened
        // yet; a test can hold the repair immediately before installation.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        // The gate and every preceding restore step may await. The reserved
        // account is checked again at the actual reconnect effect so an
        // interactive switch cannot install the old account's runtime.
        self.require_active_account(profile.account_key)?;
        // Credential state is deliberately reloaded only now, under the same
        // installation lease that serializes repair commits and refreshes.
        // If B commits and refreshes while A is delayed, A installs B's current
        // reference too; it can never drain B and reinstall A's stale transport.
        // The request's own admission — captured at request entry — is carried
        // through the reconnect's waits and registration.
        let current = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The connection does not exist for this account",
                )
            })?;
        let current_root = current
            .config_json
            .get("root_item_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| value.parse::<ItemId>().ok());
        if current.root_path != entry.record.root_path
            || current.binding != entry.record.binding
            || current.mode != entry.record.mode
            || current_root != Some(entry.root_item_id)
        {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The connection's durable identity changed during storage repair",
            ));
        }
        let entry = crate::sync::registry::RestoredConnection {
            record: current,
            ..entry
        };
        self.connect_restored_entry(
            engine,
            &entry,
            profile,
            crate::storage::RestoredConnectOptions {
                replace: true,
                release_after_connect: false,
                marker_admission: None,
            },
            guard,
        )
        .await
        .map_err(|failure| match failure {
            crate::storage::ConnectEntryFailure::Removed => error(
                wire::ProtocolErrorCode::NotFound,
                "The connection does not exist for this account",
            ),
            crate::storage::ConnectEntryFailure::Disconnected => error(
                wire::ProtocolErrorCode::Conflict,
                "the connection was disconnected while the repair was running",
            ),
            crate::storage::ConnectEntryFailure::Failed(error) => error,
        })?;
        self.require_active_account(profile.account_key)?;
        // The current durable pause intent is read and applied under the same
        // lease as the installation. This helper also guards failure-path
        // resumes with the identical post-await account check.
        self.restore_pause_intent(profile.account_key, connection, guard)
            .await?;
        let health = engine
            .health(connection)
            .await
            .map_err(crate::storage::engine_failure)?;
        Ok(health.runtime.is_active())
    }

    /// The connection's current durable pause intent. Always read fresh at
    /// the moment it is applied — under the caller's admission lease — never
    /// captured before an installation: a pause or resume committed while a
    /// repair ran must win over anything the repair observed earlier.
    async fn durable_pause_intent(
        &self,
        account_key: AccountKey,
        connection: ConnectionId,
    ) -> Result<bool, wire::ProtocolError> {
        let account = self
            .state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?;
        Ok(account
            .settings(format!("connection/{connection}/paused"))
            .await
            .map_err(crate::operations::state_error)?
            .is_some_and(|row| row.value_json.as_bool() == Some(true)))
    }

    /// Applies the latest durable pause intent while the caller retains the
    /// engine-account lease. Both a successful refresh and every repair
    /// failure restore pass through this same post-await effect guard.
    async fn restore_pause_intent(
        &self,
        account_key: AccountKey,
        connection: ConnectionId,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        let Some(engine) = &self.engine else {
            return Ok(());
        };
        let paused = self.durable_pause_intent(account_key, connection).await?;
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        // Reading durable intent can await; an interactive account switch in
        // that window makes this reservation obsolete before pause/resume.
        self.require_active_account(account_key)?;
        if paused {
            return match engine
                .pause_guarded(connection, || {
                    // The closure ends with the request's own admission: it
                    // reads the revision last, so a same-account login during
                    // any of these waits is observed here.
                    self.require_active_account(account_key)
                        .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                    if !original.is_admitted() {
                        return Err(crate::sync::EngineError::AccountChanged);
                    }
                    Ok(())
                })
                .await
            {
                // A missing runtime has no in-memory pause to restore; the
                // durable intent was never modified. Admission still ran first.
                Ok(()) | Err(crate::sync::EngineError::UnknownConnection) => Ok(()),
                Err(failure) => Err(crate::storage::engine_failure(failure)),
            };
        }
        // An unpaused user preference does not override the independent Public
        // release block. Leaving the runtime paused is the intended successful
        // post-repair state, not a refresh failure and not a durable Pause write.
        let record = self
            .state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?
            .get_connection(connection)
            .await
            .map_err(crate::operations::state_error)?;
        self.require_active_account(account_key)?;
        if record
            .as_ref()
            .is_some_and(crate::storage::public_consent_outstanding)
        {
            return Ok(());
        }
        match self
            .resume_reserved_connection(engine, account_key, connection, original)
            .await
        {
            Ok(()) => Ok(()),
            Err(failure) if failure.code == wire::ProtocolErrorCode::NotFound => Ok(()),
            Err(failure) => Err(failure),
        }
    }
}

impl RepairVerifier for Provider {
    async fn verify(
        &self,
        guard: &crate::sync::registry::AdmissionGuard,
        candidate: &SupplementalCredentialRecord,
        profile: &hfdrive_auth::AccountProfile,
        target: &hfdrive_state::ConnectionRecord,
        verification: RepairVerification<'_>,
    ) -> Result<ProbeRunOutcome, wire::ProtocolError> {
        let RepairVerification {
            root_item_id,
            visibility_revision,
            probe,
        } = verification;
        let identity = hfdrive_publication::AccountIdentity {
            issuer: &profile.issuer,
            subject: &profile.subject,
        };
        let transport = hfdrive_publication::S3Transport::bind(
            &target.binding,
            &identity,
            candidate,
            self.scheduler.wire_budget().clone(),
        )
        .map_err(|_| internal())?;
        let control = self.native_control(profile.account_key);
        let lease = control
            .capture_lease()
            .map_err(crate::storage::native_failure)?;
        let summary = crate::setup::verify_bucket_location(
            &control,
            &lease,
            &target.binding.bucket,
            &self.operations.cancellation,
        )
        .await?;
        // The bucket observation is independent of candidate proof. A
        // denied candidate, an unreadable HEAD and a failed probe all leave
        // an already-running writer quiesced and the durable Public consent
        // block installed, without changing the user's pause preference.
        if !summary.private {
            self.persist_refused_public_observation(
                profile.account_key,
                target.connection_id,
                visibility_revision,
                guard,
            )
            .await?;
        }
        #[cfg(test)]
        if DENY_CANDIDATE_AFTER_VISIBILITY.try_with(|_| ()).is_ok() {
            return Err(error(
                wire::ProtocolErrorCode::PermissionDenied,
                "The repair candidate was denied after the bucket observation",
            ));
        }
        // The candidate must read the connection's existing workspace
        // exactly: this path never initializes and never deletes.
        hfdrive_publication::coordinator::verify_existing_workspace(
            &transport,
            &lease,
            target.binding.workspace_id,
            root_item_id,
            &self.operations.cancellation,
        )
        .await
        .map_err(verify_failure)?;
        let account = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let report = self
            .execute_storage_probe(
                &account,
                probe,
                probe.mode,
                target.binding.clone(),
                Some(transport),
            )
            .await?;
        let report_path = self.write_probe_report(&report).await?;
        Ok(ProbeRunOutcome {
            report,
            report_path,
            public: !summary.private,
        })
    }
}

impl RepairRuntime for Provider {
    async fn quiesce(
        &self,
        account: AccountKey,
        connection: ConnectionId,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        match &self.engine {
            None => {}
            Some(engine) => {
                let pause_guard = original.clone();
                engine
                    .quiesce_guarded(connection, move || {
                        // The closure runs immediately before the
                        // synchronous pause and ends with the request's
                        // own admission (revision read last): a
                        // same-account sign-in during the engine-map wait
                        // can never let an obsolete repair pause the
                        // current writer.
                        self.require_active_account(account)
                            .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                        if !pause_guard.is_admitted() {
                            return Err(crate::sync::EngineError::AccountChanged);
                        }
                        Ok(())
                    })
                    .await
                    .map_err(crate::storage::engine_failure)?
            }
        }
        // A deterministic post-quiesce boundary: the commit admission
        // below must revalidate after this await before touching state.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.reservation_gate).await;
        }
        Ok(())
    }

    async fn record_visibility(
        &self,
        guard: &crate::sync::registry::AdmissionGuard,
        account: AccountKey,
        state: &hfdrive_state::StateStore,
        connection: ConnectionId,
        public: bool,
        expected_revision: u64,
    ) -> Result<(), wire::ProtocolError> {
        let (_activation, admission) = self.admit_account_commit(account).await?;
        let worker_admission = admission.clone();
        let write_guard = guard.clone();
        state
            .record_connected_visibility_if(
                connection,
                public,
                expected_revision,
                false,
                move || worker_admission.is_current() && write_guard.is_admitted(),
            )
            .await
            .map_err(crate::operations::state_error)?;
        self.require_active_account(account)?;
        if !admission.is_current() {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The active account changed while repair visibility was being persisted",
            ));
        }
        Ok(())
    }

    async fn commit_under_admission(
        &self,
        guard: &crate::sync::registry::AdmissionGuard,
        account: AccountKey,
        state: &hfdrive_state::StateStore,
        commit: StorageRepairCommit,
    ) -> Result<Result<Option<SetupRecord>, hfdrive_state::StateError>, wire::ProtocolError> {
        // Serialize the durable commit with sign-out and interactive
        // activation through the worker reply, not merely job submission.
        let _engine_account = self.engine_account.lock().await;
        let (_activation, admission) = self.admit_account_commit(account).await?;
        // The worker predicates carry the request's own admission: a
        // same-account login during the commit waits can never replace
        // the durable credentials under a newer revision.
        let staged_guard = guard.clone();
        let direct_guard = guard.clone();
        Ok(match commit.expected_staged_operation {
            Some(operation) => {
                state
                    .commit_staged_storage_repair_if(
                        commit.connection_id,
                        commit.expected_ref,
                        commit.credential_ref,
                        commit.probe_evidence,
                        operation,
                        move || admission.is_current() && staged_guard.is_admitted(),
                    )
                    .await
            }
            None => {
                state
                    .commit_storage_repair_if(
                        commit.connection_id,
                        commit.expected_ref,
                        commit.credential_ref,
                        commit.probe_evidence,
                        move || admission.is_current() && direct_guard.is_admitted(),
                    )
                    .await
            }
        })
    }

    async fn refresh(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        connection: ConnectionId,
        guard: &crate::sync::registry::AdmissionGuard,
    ) -> Result<bool, wire::ProtocolError> {
        self.refresh_connection_runtime(profile, connection, guard)
            .await
    }

    async fn restore_pause(
        &self,
        account_key: AccountKey,
        connection: ConnectionId,
        guard: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        if self.engine.is_none() {
            return Ok(());
        }
        // Failure restore must never take over or drain another account's
        // engine. Hold the existing admission lease, reject a switched
        // reservation, and require any established engine owner to be the
        // same reserved account before applying the pause intent.
        let engine_account = self.engine_account.lock().await;
        self.require_active_account(account_key)?;
        if engine_account.is_some_and(|owner| owner != account_key) {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The active account changed while the request was running; retry from the active account",
            ));
        }
        self.restore_pause_intent(account_key, connection, guard)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::ids::{AccountKey, OperationId, WorkspaceId};
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, Namespace, OwnerId, OwnerKind, RemotePrefix,
    };
    use hfdrive_protocol::{ProbeCheck, ProbeCheckKind, ProbeOutcome};
    use hfdrive_publication::probe::{ProbeCapabilities, ProbeCleanupReport, WireBytes};
    use hfdrive_state::{AccountRecord, AccountStatus, SetupDraft, StatePaths, StateStore};
    use std::sync::{Arc, Mutex};

    const ISSUER: &str = "https://huggingface.co";
    const SUBJECT: &str = "repair-test-subject";

    fn profile() -> hfdrive_auth::AccountProfile {
        hfdrive_auth::AccountProfile {
            account_key: AccountKey::from_subject(ISSUER, SUBJECT),
            issuer: ISSUER.to_owned(),
            subject: SUBJECT.to_owned(),
            namespace: Namespace::new("repair-person".to_owned()).unwrap(),
            avatar_url: None,
            orgs: Vec::new(),
            granted_scopes: Some(Vec::new()),
            purpose_covered: true,
            org_consent_requested: false,
            reconsent_required_for_storage: false,
        }
    }

    fn binding(bucket_id: &str, owner_id: &str, workspace: WorkspaceId) -> DriveBinding {
        DriveBinding {
            account_key: AccountKey::from_subject(ISSUER, SUBJECT),
            bucket: BucketBinding {
                bucket_id: BucketId::new(bucket_id.to_owned()).unwrap(),
                bucket_name: BucketName::new("repair-bucket".to_owned()).unwrap(),
                owner_id: OwnerId::new(owner_id.to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                owner_namespace: Namespace::new("repair-person".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
            workspace_id: workspace,
        }
    }

    /// A report that proves full writable access for `connection`.
    fn passing_report(run_id: uuid::Uuid, connection: ConnectionId) -> ProbeReport {
        ProbeReport {
            run_id,
            connection_id: connection,
            mode: ProbeMode::Full,
            resumed: false,
            checks: vec![ProbeCheck {
                kind: ProbeCheckKind::NativeUploadVisibleNatively,
                expected: "e".into(),
                observed: "o".into(),
                outcome: ProbeOutcome::Passed,
                detail: None,
            }],
            capabilities: ProbeCapabilities {
                native_write: true,
                xet_upload: true,
                xet_range: true,
                s3_read: true,
                conditional_create: true,
                conditional_replace: true,
                strong_etag: true,
                read_only: false,
            },
            created_keys: Vec::new(),
            cleanup: ProbeCleanupReport::default(),
            wire_bytes: Some(WireBytes {
                wire_write_bytes: 1,
                wire_read_bytes: 1,
            }),
            staging_kept: false,
        }
    }

    struct CallLog {
        events: Vec<String>,
        refresh_result: Result<bool, wire::ProtocolError>,
    }

    struct FakeRuntime(Mutex<CallLog>);

    impl FakeRuntime {
        fn new(refresh_result: Result<bool, wire::ProtocolError>) -> Self {
            Self(Mutex::new(CallLog {
                events: Vec::new(),
                refresh_result,
            }))
        }
        fn events(&self) -> Vec<String> {
            self.0.lock().unwrap().events.clone()
        }
    }

    impl RepairRuntime for FakeRuntime {
        fn quiesce(
            &self,
            _account: AccountKey,
            connection: ConnectionId,
            _guard: &crate::sync::registry::AdmissionGuard,
        ) -> impl Future<Output = Result<(), wire::ProtocolError>> + Send {
            let id = *connection.as_uuid();
            async move {
                self.0.lock().unwrap().events.push(format!("quiesce:{id}"));
                Ok(())
            }
        }
        fn refresh(
            &self,
            _profile: &hfdrive_auth::AccountProfile,
            connection: ConnectionId,
            _guard: &crate::sync::registry::AdmissionGuard,
        ) -> impl Future<Output = Result<bool, wire::ProtocolError>> + Send {
            let id = *connection.as_uuid();
            async move {
                self.0.lock().unwrap().events.push(format!("refresh:{id}"));
                // One successful refresh leaves the runtime at the
                // connection's current durable pause intent; a failed or
                // inactive refresh restores nothing itself (the executor's
                // pause-restore does).
                self.0.lock().unwrap().refresh_result.clone()
            }
        }
        fn restore_pause(
            &self,
            _account: AccountKey,
            connection: ConnectionId,
            _guard: &crate::sync::registry::AdmissionGuard,
        ) -> impl Future<Output = Result<(), wire::ProtocolError>> + Send {
            let id = *connection.as_uuid();
            async move {
                self.0
                    .lock()
                    .unwrap()
                    .events
                    .push(format!("restore_pause:{id}"));
                Ok(())
            }
        }
    }

    /// Verifies what the executor actually staged: the candidate record must
    /// carry the target's connection identity (rebound, not source), and the
    /// configured report outcome decides the run.
    type ReportFor = dyn Fn(&SupplementalCredentialRecord, ProbeRequest, ConnectionId) -> ProbeReport
        + Send
        + Sync;

    struct FakeVerifier {
        logs: Mutex<Vec<(uuid::Uuid, uuid::Uuid)>>,
        public: bool,
        report_for: Box<ReportFor>,
    }

    impl FakeVerifier {
        fn passing() -> Self {
            Self {
                logs: Mutex::new(Vec::new()),
                public: false,
                report_for: Box::new(|_candidate, probe, connection| {
                    passing_report(*probe.run_id.as_uuid(), connection)
                }),
            }
        }
        fn passing_public() -> Self {
            Self {
                public: true,
                ..Self::passing()
            }
        }
        fn failing_checks() -> Self {
            Self {
                logs: Mutex::new(Vec::new()),
                public: false,
                report_for: Box::new(|_candidate, probe, connection| {
                    let mut report = passing_report(*probe.run_id.as_uuid(), connection);
                    for check in &mut report.checks {
                        check.outcome = ProbeOutcome::Failed;
                    }
                    report
                }),
            }
        }
    }

    impl RepairVerifier for FakeVerifier {
        fn verify(
            &self,
            _guard: &crate::sync::registry::AdmissionGuard,
            candidate: &SupplementalCredentialRecord,
            _profile: &hfdrive_auth::AccountProfile,
            target: &hfdrive_state::ConnectionRecord,
            verification: RepairVerification<'_>,
        ) -> impl Future<Output = Result<ProbeRunOutcome, wire::ProtocolError>> + Send {
            let context_connection = candidate.context().connection_id;
            let target_id = target.connection_id;
            let report = (self.report_for)(candidate, verification.probe.clone(), target_id);
            async move {
                self.logs
                    .lock()
                    .unwrap()
                    .push((context_connection, *target_id.as_uuid()));
                Ok(ProbeRunOutcome {
                    report,
                    report_path: "report.json".to_owned(),
                    public: self.public,
                })
            }
        }
    }

    /// Models B staging a replacement while A's candidate verification is in
    /// flight. A's commit must then lose the exact staging-operation fence.
    struct StagingVerifier {
        state: Arc<StateStore>,
        setup_id: hfdrive_core::ids::SetupId,
        operation: OperationId,
        reference: CredentialRef,
        expected: SupplementalCredentialRecord,
    }

    impl RepairVerifier for StagingVerifier {
        fn verify(
            &self,
            _guard: &crate::sync::registry::AdmissionGuard,
            candidate: &SupplementalCredentialRecord,
            _profile: &hfdrive_auth::AccountProfile,
            target: &hfdrive_state::ConnectionRecord,
            verification: RepairVerification<'_>,
        ) -> impl Future<Output = Result<ProbeRunOutcome, wire::ProtocolError>> + Send {
            assert_eq!(candidate, &self.expected, "A verifies its own pair");
            let report = passing_report(*verification.probe.run_id.as_uuid(), target.connection_id);
            async move {
                self.state
                    .stage_storage_repair_credentials(
                        self.setup_id,
                        self.operation,
                        self.reference.clone(),
                    )
                    .await
                    .unwrap();
                Ok(ProbeRunOutcome {
                    report,
                    report_path: "report.json".to_owned(),
                    public: false,
                })
            }
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        state: Arc<StateStore>,
        paths: StatePaths,
        profile: hfdrive_auth::AccountProfile,
        target: ConnectionId,
        source: ConnectionId,
    }

    /// The fixture's target connection root directory name inside the
    /// temporary tree; the cleanup guard names the same root.
    const TARGET_ROOT_NAME: &str = "repair-target-root";

    /// Real state fixtures: one connected target whose stored publication
    /// credential loads and binds but carries dead key material — the pair the
    /// repair replaces — one verified source reservation on the same bucket
    /// whose protected pair loads under its original context.
    async fn fixture(bucket_id: &str) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        // The state tree and the connection's local root are siblings: root
        // admission refuses a sync root that overlaps the application state
        // directory, so a root nested in the state base is never admitted.
        let paths = StatePaths::new(dir.path().join("state"));
        let state = Arc::new(StateStore::open(paths.clone()).await.unwrap());
        let profile = profile();
        state
            .record_account(AccountRecord {
                account_key: profile.account_key,
                issuer: profile.issuer.clone(),
                subject: profile.subject.clone(),
                namespace: "repair-person".to_owned(),
                credential_ref: CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: AccountStatus::Active,
            })
            .await
            .unwrap();

        // Source reservation on the same bucket with a verified probe record.
        let source_ws = WorkspaceId::new();
        let source_binding = binding(bucket_id, "owner-1", source_ws);
        let source = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: profile.account_key,
                binding: source_binding.clone(),
                initialize: false,
            })
            .await
            .unwrap();
        state
            .record_setup_credentials(
                source.setup_id,
                CredentialRef("s3-source.hfdcred".to_owned()),
            )
            .await
            .unwrap();
        state
            .record_probe_evidence(
                source.setup_id,
                serde_json::to_value(passing_report(uuid::Uuid::new_v4(), source.connection_id))
                    .unwrap(),
            )
            .await
            .unwrap();
        // The source's protected pair, under its own original context.
        let store = CredentialStore::open(
            paths
                .account(profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        let source_context =
            protection_context(&source_binding, &profile, source.connection_id).unwrap();
        let source_entropy = source_context
            .entropy(*source.connection_id.as_uuid())
            .unwrap();
        let record = SupplementalCredentialRecord::new(
            source_context,
            "AKIASOURCEKEYID123".to_owned(),
            "source-secret-material-1234567890".to_owned(),
        )
        .unwrap();
        let encoded = record.encode().unwrap();
        let name = RecordName::new("s3-source.hfdcred").unwrap();
        store
            .save_record(&name, encoded.as_slice(), Some(&source_entropy))
            .unwrap();

        // Target: connected, same bucket, its own workspace and root item.
        let target_ws = WorkspaceId::new();
        let target_binding = binding(bucket_id, "owner-1", target_ws);
        let target = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: profile.account_key,
                binding: target_binding.clone(),
                initialize: false,
            })
            .await
            .unwrap();
        state
            .record_setup_credentials(
                target.setup_id,
                CredentialRef("s3-target.hfdcred".to_owned()),
            )
            .await
            .unwrap();
        // The target's own protected pair, under its own original context. It
        // must load and bind exactly as the setup flow stored it — a real
        // runtime drives this connection's root through it — but its key
        // material is dead and can never reach storage.
        let target_context =
            protection_context(&target_binding, &profile, target.connection_id).unwrap();
        let target_entropy = target_context
            .entropy(*target.connection_id.as_uuid())
            .unwrap();
        let target_record = SupplementalCredentialRecord::new(
            target_context,
            "AKIATARGETKEYID123".to_owned(),
            "target-secret-material-1234567890".to_owned(),
        )
        .unwrap();
        let target_encoded = target_record.encode().unwrap();
        let target_name = RecordName::new("s3-target.hfdcred").unwrap();
        store
            .save_record(
                &target_name,
                target_encoded.as_slice(),
                Some(&target_entropy),
            )
            .unwrap();
        let root_item = ItemId::new();
        // A real local root: the runtime refresh restores this connection's
        // registration and reconnects its actual root. It sits beside the
        // state tree, never inside it.
        let target_root = dir.path().join(TARGET_ROOT_NAME);
        std::fs::create_dir(&target_root).unwrap();
        state
            .attach_setup_preview(
                target.setup_id,
                serde_json::json!({ "root_item_id": root_item.to_string() }),
                target_root,
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        state.finalize_setup(target.setup_id).await.unwrap();

        Fixture {
            _dir: dir,
            state,
            paths,
            profile,
            target: target.connection_id,
            source: source.connection_id,
        }
    }

    fn request(target: ConnectionId, source: ConnectionId) -> wire::RepairStorageRequest {
        wire::RepairStorageRequest {
            operation_id: uuid::Uuid::new_v4(),
            connection_id: *target.as_uuid(),
            credentials_from_connection_id: *source.as_uuid(),
            staging_operation_id: None,
        }
    }

    fn staged_request(target: ConnectionId, staging: OperationId) -> wire::RepairStorageRequest {
        wire::RepairStorageRequest {
            staging_operation_id: Some(*staging.as_uuid()),
            ..request(target, target)
        }
    }

    #[tokio::test]
    async fn mismatched_bucket_is_refused_and_nothing_is_touched() {
        let target_fixture = fixture("bucket-a").await;
        let source_fixture = fixture("bucket-b").await;
        // Borrow the source reservation of the foreign-bucket fixture by
        // running against the first fixture with the second's source id: the
        // identity/bucket check must refuse before any credential work.
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &target_fixture.profile,
            state: target_fixture.state.as_ref(),
            paths: &target_fixture.paths,
        };
        let error = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(target_fixture.target, source_fixture.source),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.code,
            wire::ProtocolErrorCode::NotFound,
            "an unknown source is refused, not repaired"
        );
        // The target's old credential ref is untouched.
        let account = target_fixture
            .state
            .open_account(target_fixture.profile.account_key)
            .await
            .unwrap();
        let record = account
            .get_connection(target_fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.s3_ref,
            Some(CredentialRef("s3-target.hfdcred".to_owned()))
        );
    }

    #[tokio::test]
    async fn cross_bucket_source_is_refused_before_credential_work() {
        let fixture_a = fixture("bucket-a").await;
        let fixture_b = fixture("bucket-b").await;
        let foreign_source = fixture_b.source;
        // Connect the foreign source id into fixture A's state as a different
        // bucket reservation so the request is well-formed but the bucket
        // identity disagrees.
        let foreign_setup = fixture_b
            .state
            .get_setup_by_connection(foreign_source)
            .await
            .unwrap()
            .unwrap();
        let account = fixture_a
            .state
            .open_account(fixture_a.profile.account_key)
            .await
            .unwrap();
        let _ = account;
        // The source lookup is scoped to the target's own state, so the
        // foreign reservation cannot even be resolved: refused as unknown.
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture_a.profile,
            state: fixture_a.state.as_ref(),
            paths: &fixture_a.paths,
        };
        let error = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(fixture_a.target, foreign_setup.connection_id),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::NotFound);
    }

    #[tokio::test]
    async fn same_bucket_but_other_owner_is_refused() {
        let target_fixture = fixture("bucket-shared").await;
        // A source reservation on the same bucket name but a different owner
        // id must be refused by stable identity.
        let state = target_fixture.state.clone();
        let foreign_binding = binding("bucket-shared", "owner-2", WorkspaceId::new());
        let foreign = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: target_fixture.profile.account_key,
                binding: foreign_binding,
                initialize: false,
            })
            .await
            .unwrap();
        state
            .record_setup_credentials(
                foreign.setup_id,
                CredentialRef("s3-foreign.hfdcred".to_owned()),
            )
            .await
            .unwrap();
        state
            .record_probe_evidence(
                foreign.setup_id,
                serde_json::to_value(passing_report(uuid::Uuid::new_v4(), foreign.connection_id))
                    .unwrap(),
            )
            .await
            .unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &target_fixture.profile,
            state: target_fixture.state.as_ref(),
            paths: &target_fixture.paths,
        };
        let error = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(target_fixture.target, foreign.connection_id),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.code,
            wire::ProtocolErrorCode::Conflict,
            "a different owner is a conflict"
        );
        let account = target_fixture
            .state
            .open_account(target_fixture.profile.account_key)
            .await
            .unwrap();
        let record = account
            .get_connection(target_fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.s3_ref,
            Some(CredentialRef("s3-target.hfdcred".to_owned()))
        );
    }

    #[tokio::test]
    async fn ordinarily_connected_target_can_be_its_own_repair_source_without_seeded_evidence() {
        let fixture = fixture("bucket-a").await;
        let before = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.status, SetupStatus::Connected);
        assert!(
            before.probe_evidence_json.is_none(),
            "this regression starts with no source probe evidence in SQLite"
        );
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let verifier = FakeVerifier::passing();
        let outcome = execute_storage_repair(
            &inputs,
            &verifier,
            &FakeRuntime::new(Ok(true)),
            request(fixture.target, fixture.target),
        )
        .await
        .unwrap();
        assert!(outcome.repaired);
        assert_eq!(
            verifier.logs.lock().unwrap().as_slice(),
            &[(*fixture.target.as_uuid(), *fixture.target.as_uuid())]
        );
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        let repaired = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let reference = repaired
            .s3_ref
            .expect("fresh target candidate is installed");
        assert!(reference.0.starts_with("s3-repair-"));
        let setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let evidence = setup
            .probe_evidence_json
            .expect("fresh target probe evidence");
        assert!(crate::setup::probe_proves_writable(
            &evidence,
            fixture.target
        ));
    }

    #[tokio::test]
    async fn newly_staged_pair_repairs_revoked_target_without_preseeded_evidence() {
        let fixture = fixture("bucket-revoked").await;
        let target_setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert!(target_setup.probe_evidence_json.is_none());
        let context =
            protection_context(&target_setup.binding, &fixture.profile, fixture.target).unwrap();
        let replacement = SupplementalCredentialRecord::new(
            context.clone(),
            "AKIAREPLACEMENT123".to_owned(),
            "corrected-secret-material-1234567890".to_owned(),
        )
        .unwrap();
        let store = CredentialStore::open(
            fixture
                .paths
                .account(fixture.profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        let staged_name = RecordName::new("s3-setup-corrected").unwrap();
        store
            .save_record(
                &staged_name,
                replacement.encode().unwrap().as_slice(),
                Some(&context.entropy(*fixture.target.as_uuid()).unwrap()),
            )
            .unwrap();
        // This is the state transition used by the shipped
        // set_publication_credentials command for a connected drive. It does
        // not admit another root and does not activate the unproven pair.
        let staging_operation = OperationId::new();
        fixture
            .state
            .stage_storage_repair_credentials(
                target_setup.setup_id,
                staging_operation,
                CredentialRef(staged_name.as_str().to_owned()),
            )
            .await
            .unwrap();
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        assert_eq!(
            account
                .get_connection(fixture.target)
                .await
                .unwrap()
                .unwrap()
                .s3_ref,
            Some(CredentialRef("s3-target.hfdcred".to_owned()))
        );

        let expected = SupplementalCredentialRecord::new(
            context,
            "AKIAREPLACEMENT123".to_owned(),
            "corrected-secret-material-1234567890".to_owned(),
        )
        .unwrap();
        let verifier = FakeVerifier {
            logs: Mutex::new(Vec::new()),
            public: false,
            report_for: Box::new(move |candidate, probe, connection| {
                assert_eq!(
                    candidate, &expected,
                    "repair must use the new pair, not the revoked one"
                );
                passing_report(*probe.run_id.as_uuid(), connection)
            }),
        };
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let outcome = execute_storage_repair(
            &inputs,
            &verifier,
            &FakeRuntime::new(Ok(true)),
            staged_request(fixture.target, staging_operation),
        )
        .await
        .unwrap();
        assert!(outcome.repaired);
        let repaired = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert!(
            repaired
                .s3_ref
                .as_ref()
                .is_some_and(|reference| reference.0.starts_with("s3-repair-"))
        );
        let setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert!(
            fixture
                .state
                .pending_storage_repair_credentials(target_setup.setup_id)
                .await
                .unwrap()
                .is_none(),
            "the guarded commit consumes the exact staged candidate"
        );
        assert!(crate::setup::probe_proves_writable(
            setup.probe_evidence_json.as_ref().unwrap(),
            fixture.target,
        ));
        let preview = setup.preview_json.as_ref().unwrap();
        assert_eq!(
            preview["credential_ref"].as_str(),
            setup
                .credential_ref
                .as_ref()
                .map(|reference| reference.0.as_str()),
            "the next connected replay uses the repaired pair, not the revoked one"
        );
        assert_eq!(
            preview["evidence_generation"].as_u64(),
            Some(setup.evidence_generation)
        );

        let verifier_after_commit = FakeVerifier::passing();
        let runtime_after_commit = FakeRuntime::new(Ok(true));
        let consumed = execute_storage_repair(
            &inputs,
            &verifier_after_commit,
            &runtime_after_commit,
            staged_request(fixture.target, staging_operation),
        )
        .await
        .expect_err("a consumed staging slot never falls back to the installed pair");
        assert_eq!(consumed.code, wire::ProtocolErrorCode::Conflict);
        assert!(verifier_after_commit.logs.lock().unwrap().is_empty());
        assert!(runtime_after_commit.events().is_empty());
    }

    #[tokio::test]
    async fn consent_blocked_public_repair_returns_receipt_and_consumes_staging() {
        let fixture = fixture("bucket-public-consent-postcommit").await;
        let target_setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let staging_operation = OperationId::new();
        // The existing target record already has the exact target protection
        // context, so it is a compact valid staged candidate for this executor
        // regression; the commit still installs a distinct repair record.
        fixture
            .state
            .stage_storage_repair_credentials(
                target_setup.setup_id,
                staging_operation,
                CredentialRef("s3-target.hfdcred".to_owned()),
            )
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let runtime = FakeRuntime::new(Err(error(
            wire::ProtocolErrorCode::Conflict,
            "Public history consent blocks the refreshed writer",
        )));
        let outcome = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing_public(),
            &runtime,
            staged_request(fixture.target, staging_operation),
        )
        .await
        .expect("consent blocking is a valid post-commit repair outcome");
        assert!(!outcome.repaired);
        assert!(outcome.report_path.is_some());

        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        let repaired = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert!(
            repaired
                .s3_ref
                .as_ref()
                .is_some_and(|reference| reference.0.starts_with("s3-repair-")),
            "the repair credential remains committed"
        );
        assert!(crate::storage::public_consent_outstanding(&repaired));
        assert!(
            fixture
                .state
                .pending_storage_repair_credentials(target_setup.setup_id)
                .await
                .unwrap()
                .is_none(),
            "the successful guarded commit consumes the staged operation"
        );
        assert!(
            account
                .settings(format!("connection/{}/paused", fixture.target))
                .await
                .unwrap()
                .is_none(),
            "the initially unpaused user's pause intent was never rewritten"
        );
        assert!(
            !runtime
                .events()
                .iter()
                .any(|event| event.starts_with("restore_pause:")),
            "no failure-path pause restore follows the consent outcome"
        );
    }

    #[tokio::test]
    async fn a_cannot_verify_b_when_b_stages_before_a_repairs() {
        let fixture = fixture("bucket-staging-before-probe").await;
        let target_setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let operation_a = OperationId::new();
        let operation_b = OperationId::new();
        let reference_b = CredentialRef("s3-staged-b".to_owned());
        fixture
            .state
            .stage_storage_repair_credentials(
                target_setup.setup_id,
                operation_b,
                reference_b.clone(),
            )
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let verifier = FakeVerifier::passing();
        let runtime = FakeRuntime::new(Ok(true));
        let failure = execute_storage_repair(
            &inputs,
            &verifier,
            &runtime,
            staged_request(fixture.target, operation_a),
        )
        .await
        .expect_err("A's staging ID cannot select B's pending pair");
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(
            verifier.logs.lock().unwrap().is_empty(),
            "the mismatch is refused before candidate verification or probing"
        );
        assert!(runtime.events().is_empty());
        assert_eq!(
            fixture
                .state
                .pending_storage_repair_credentials(target_setup.setup_id)
                .await
                .unwrap(),
            Some((operation_b, reference_b)),
            "A neither consumes nor replaces B's staged slot"
        );
    }

    #[tokio::test]
    async fn newer_staging_during_probe_blocks_a_and_b_verifies_only_b() {
        let fixture = fixture("bucket-staging-race").await;
        let target_setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let context =
            protection_context(&target_setup.binding, &fixture.profile, fixture.target).unwrap();
        let entropy = context.entropy(*fixture.target.as_uuid()).unwrap();
        let store = CredentialStore::open(
            fixture
                .paths
                .account(fixture.profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        let credential_a = SupplementalCredentialRecord::new(
            context.clone(),
            "AKIASTAGEDAAAAAAA".to_owned(),
            "staged-secret-a-1234567890".to_owned(),
        )
        .unwrap();
        let name_a = RecordName::new("s3-staged-a").unwrap();
        store
            .save_record(
                &name_a,
                credential_a.encode().unwrap().as_slice(),
                Some(&entropy),
            )
            .unwrap();
        let credential_b = SupplementalCredentialRecord::new(
            context,
            "AKIASTAGEDBBBBBBB".to_owned(),
            "staged-secret-b-1234567890".to_owned(),
        )
        .unwrap();
        let name_b = RecordName::new("s3-staged-b").unwrap();
        store
            .save_record(
                &name_b,
                credential_b.encode().unwrap().as_slice(),
                Some(&entropy),
            )
            .unwrap();

        let operation_a = OperationId::new();
        let operation_b = OperationId::new();
        fixture
            .state
            .stage_storage_repair_credentials(
                target_setup.setup_id,
                operation_a,
                CredentialRef(name_a.as_str().to_owned()),
            )
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let verifier = StagingVerifier {
            state: fixture.state.clone(),
            setup_id: target_setup.setup_id,
            operation: operation_b,
            reference: CredentialRef(name_b.as_str().to_owned()),
            expected: credential_a,
        };
        let error = execute_storage_repair(
            &inputs,
            &verifier,
            &FakeRuntime::new(Ok(true)),
            staged_request(fixture.target, operation_a),
        )
        .await
        .expect_err("A cannot erase B after B stages during A's probe");
        assert_eq!(error.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            fixture
                .state
                .pending_storage_repair_credentials(target_setup.setup_id)
                .await
                .unwrap(),
            Some((operation_b, CredentialRef(name_b.as_str().to_owned())))
        );

        let verifier_b = FakeVerifier {
            logs: Mutex::new(Vec::new()),
            public: false,
            report_for: Box::new(move |candidate, probe, connection| {
                assert_eq!(candidate, &credential_b, "B never verifies A's pair");
                passing_report(*probe.run_id.as_uuid(), connection)
            }),
        };
        let outcome = execute_storage_repair(
            &inputs,
            &verifier_b,
            &FakeRuntime::new(Ok(true)),
            staged_request(fixture.target, operation_b),
        )
        .await
        .expect("B repairs with its own staged pair");
        assert!(outcome.repaired);
        assert!(
            fixture
                .state
                .pending_storage_repair_credentials(target_setup.setup_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn failed_storage_check_preserves_old_reference_and_pause_intent() {
        let fixture = fixture("bucket-a").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        // The user had durably paused this connection: the repair must not
        // rewrite that intent on any failure.
        account
            .set_settings(
                format!("connection/{}/paused", fixture.target),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let runtime = FakeRuntime::new(Ok(true));
        let error = execute_storage_repair(
            &inputs,
            &FakeVerifier::failing_checks(),
            &runtime,
            request(fixture.target, fixture.source),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::PermissionDenied);
        // Verification runs before any runtime coordination: nothing was
        // quiesced or refreshed, and the old credential state stands.
        assert!(
            runtime.events().is_empty(),
            "no runtime coordination on a failed check: {:?}",
            runtime.events()
        );
        let record = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.s3_ref,
            Some(CredentialRef("s3-target.hfdcred".to_owned()))
        );
        let setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            setup.credential_ref,
            Some(CredentialRef("s3-target.hfdcred".to_owned()))
        );
        let paused = account
            .settings(format!("connection/{}/paused", fixture.target))
            .await
            .unwrap()
            .is_some_and(|row| row.value_json.as_bool() == Some(true));
        assert!(paused, "the durable pause intent survives a failed repair");
    }

    #[tokio::test]
    async fn successful_repair_preserves_target_root_workspace_and_work_and_never_touches_source() {
        let fixture = fixture("bucket-a").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        // Pending local work survives the repair.
        account
            .record_outbox(hfdrive_state::OutboxEntry {
                connection_id: fixture.target,
                operation_id: OperationId::new(),
                item_id: Some(ItemId::new()),
                base_commit: None,
                base_json: None,
                observed_generation: 5,
                intent_json: serde_json::json!({"fixture": true}),
                state: hfdrive_state::OutboxState::Observed,
                snapshot_id: None,
                object_ref: None,
                candidate_commit: None,
                candidate_head_json: None,
                expected_etag: None,
                retry_class: hfdrive_state::RetryClass::None,
                next_attempt_at_ms: None,
            })
            .await
            .unwrap();
        let source_before = fixture
            .state
            .get_setup_by_connection(fixture.source)
            .await
            .unwrap()
            .unwrap();
        let target_before = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let verifier = FakeVerifier::passing();
        let runtime = FakeRuntime::new(Ok(true));
        let outcome = execute_storage_repair(
            &inputs,
            &verifier,
            &runtime,
            request(fixture.target, fixture.source),
        )
        .await
        .unwrap();
        assert!(outcome.repaired);
        assert_eq!(outcome.connection_id, fixture.target);
        assert_eq!(outcome.report_path.as_deref(), Some("report.json"));

        // The staged candidate the verifier proved was rebound to the target.
        let rebinds = verifier.logs.lock().unwrap().clone();
        assert_eq!(
            rebinds,
            vec![(*fixture.target.as_uuid(), *fixture.target.as_uuid())]
        );

        // Credential state moved; root, workspace, mode and work did not.
        let record = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.s3_ref.as_ref().unwrap().0,
            format!("s3-repair-{}", outcome_operation_id(&record))
        );
        assert_eq!(record.root_path, target_before.root_path);
        assert_eq!(
            record.binding.workspace_id,
            target_before.binding.workspace_id
        );
        assert_eq!(record.mode, target_before.mode);
        let mut expected_config = target_before.config_json.clone();
        expected_config["visibility"] = serde_json::json!("private");
        expected_config["visibility_revision"] = serde_json::json!(1);
        expected_config["accepted_visibility_revision"] = serde_json::json!(1);
        expected_config["public_consent_required"] = serde_json::json!(false);
        assert_eq!(record.config_json, expected_config);
        assert_eq!(
            account
                .list_outbox(fixture.target, None, 10)
                .await
                .unwrap()
                .len(),
            1
        );

        // The source reservation and its protected record are untouched.
        let source_after = fixture
            .state
            .get_setup_by_connection(fixture.source)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source_after, source_before);
        let store = CredentialStore::open(
            fixture
                .paths
                .account(fixture.profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        let source_context =
            protection_context(&source_before.binding, &fixture.profile, fixture.source).unwrap();
        let entropy = source_context.entropy(*fixture.source.as_uuid()).unwrap();
        let plaintext = store
            .load_record(
                &RecordName::new("s3-source.hfdcred").unwrap(),
                Some(&entropy),
            )
            .unwrap();
        let source_record = SupplementalCredentialRecord::decode(plaintext.expose()).unwrap();
        source_record.validate_context(&source_context).unwrap();

        // Quiesce, then one refresh that restores the pause intent; no
        // separate pause-restore follows a successful refresh.
        let events = runtime.events();
        assert_eq!(
            events,
            vec![
                format!("quiesce:{}", fixture.target),
                format!("refresh:{}", fixture.target),
            ]
        );
    }

    /// The staged record name is derived from the repair's operation id; this
    /// helper recovers it from the committed reference for assertions.
    fn outcome_operation_id(record: &hfdrive_state::ConnectionRecord) -> String {
        record
            .s3_ref
            .as_ref()
            .unwrap()
            .0
            .strip_prefix("s3-repair-")
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn refresh_failure_reports_unrepaired_but_commit_is_retained() {
        let fixture = fixture("bucket-a").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        account
            .set_settings(
                format!("connection/{}/paused", fixture.target),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let runtime = FakeRuntime::new(Err(crate::operations::internal()));
        let outcome = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &runtime,
            request(fixture.target, fixture.source),
        )
        .await
        .unwrap();
        // Honest reporting: the commit happened but the binding is not active.
        assert!(!outcome.repaired);
        let record = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert!(
            record.s3_ref.as_ref().unwrap().0.starts_with("s3-repair-"),
            "the committed repair is retained"
        );
        let paused = account
            .settings(format!("connection/{}/paused", fixture.target))
            .await
            .unwrap()
            .is_some_and(|row| row.value_json.as_bool() == Some(true));
        assert!(paused, "the durable pause intent stands");
        let events = runtime.events();
        assert_eq!(events[2], format!("restore_pause:{}", fixture.target));
    }

    /// An inactive refresh result (here: the refresh proved no active
    /// binding) still owes the quiesced runtime its pause restore: the
    /// executor restores it rather than leaving the runtime paused behind an
    /// inactive result.
    #[tokio::test]
    async fn inactive_refresh_result_still_restores_the_pause_intent() {
        let fixture = fixture("bucket-a").await;
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let runtime = FakeRuntime::new(Ok(false));
        let outcome = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &runtime,
            request(fixture.target, fixture.source),
        )
        .await
        .unwrap();
        assert!(
            !outcome.repaired,
            "an inactive refresh is reported honestly"
        );
        let events = runtime.events();
        assert_eq!(
            events,
            vec![
                format!("quiesce:{}", fixture.target),
                format!("refresh:{}", fixture.target),
                format!("restore_pause:{}", fixture.target),
            ]
        );
    }

    #[tokio::test]
    async fn account_commit_then_control_failure_keeps_the_referenced_credential() {
        let fixture = fixture("bucket-a").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        let before = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        account
            .set_settings(
                format!("connection/{}/paused", fixture.target),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();

        // Fail only the control mirror write, after the account transaction
        // has atomically adopted the new reference and capability evidence.
        let control =
            rusqlite::Connection::open(fixture.paths.base().join("control.sqlite3")).unwrap();
        control
            .execute_batch(
                "CREATE TRIGGER fail_repair_mirror BEFORE UPDATE OF s3_ref ON connections
             BEGIN SELECT RAISE(ABORT, 'injected mirror failure'); END;",
            )
            .unwrap();
        drop(control);

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let result = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(fixture.target, fixture.source),
        )
        .await;
        assert!(
            result.is_err(),
            "a failed mirror must not report a completed repair"
        );

        let adopted = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(adopted.s3_ref, before.s3_ref);
        let context =
            protection_context(&adopted.binding, &fixture.profile, fixture.target).unwrap();
        let entropy = context.entropy(*fixture.target.as_uuid()).unwrap();
        let store = CredentialStore::open(
            fixture
                .paths
                .account(fixture.profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        let name = RecordName::new(&adopted.s3_ref.unwrap().0).unwrap();
        let plaintext = store
            .load_record(&name, Some(&entropy))
            .expect("a committed reference must still name a readable protected record");
        let record = SupplementalCredentialRecord::decode(plaintext.expose()).unwrap();
        record.validate_context(&context).unwrap();
        assert!(
            account
                .settings(format!("connection/{}/paused", fixture.target))
                .await
                .unwrap()
                .unwrap()
                .value_json
                .as_bool()
                .unwrap()
        );
    }

    #[tokio::test]
    async fn read_only_target_is_refused() {
        let fixture = fixture("bucket-a").await;
        // Rebuild the target as a read-only connection in the same fixture.
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        let _ = account;
        let state = fixture.state.clone();
        let read_only = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: fixture.profile.account_key,
                binding: binding("bucket-a", "owner-1", WorkspaceId::new()),
                initialize: false,
            })
            .await
            .unwrap();
        state
            .attach_setup_preview(
                read_only.setup_id,
                serde_json::json!({ "root_item_id": ItemId::new().to_string() }),
                std::path::PathBuf::from("C:\\hfdrive-repair-ro"),
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        state.finalize_setup(read_only.setup_id).await.unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let error = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(read_only.connection_id, fixture.source),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::ReadOnly);
    }

    #[tokio::test]
    async fn repair_ledger_replays_the_committed_result_without_reexecution() {
        // The durable operation ledger binds one operation id to one exact
        // request; a committed repair replays its persisted result and a
        // second execution attempt cannot duplicate the credential commit.
        let fixture = fixture("bucket-a").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        let request_value = serde_json::to_value(request(fixture.target, fixture.source)).unwrap();
        let operation_id = OperationId::from_uuid(
            request_value["operation_id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        )
        .unwrap();
        let begin = hfdrive_state::BeginOperationRequest {
            operation_id,
            kind: "repair_storage".to_owned(),
            request: request_value.clone(),
            effect_class: hfdrive_state::EffectClass::External,
            account_key: Some(fixture.profile.account_key),
            connection_id: Some(fixture.target),
            bucket_creation_operation_id: None,
        };
        let outcome = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            serde_json::from_value(request_value.clone()).unwrap(),
        )
        .await
        .unwrap();
        let result = serde_json::json!({
            "connection_id": outcome.connection_id.to_string(),
            "repaired": outcome.repaired,
            "run_id": outcome.run_id.to_string(),
            "report_path": outcome.report_path,
        });
        // Persist the committed receipt exactly as the provider does.
        fixture.state.begin_operation(begin.clone()).await.unwrap();
        fixture
            .state
            .finish_operation(operation_id, result.clone())
            .await
            .unwrap();

        // A replay of the same operation id returns the persisted result and
        // never re-executes: the credential reference is unchanged.
        let replayed = fixture.state.begin_operation(begin).await.unwrap();
        let hfdrive_state::BeginOutcome::Replayed(record) = replayed else {
            panic!("the committed operation must replay");
        };
        assert_eq!(record.result_json, Some(result));
        // The credential reference is exactly what the first execution
        // committed; a replay cannot duplicate or replace it.
        let stored = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        let setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.s3_ref, setup.credential_ref);
        assert!(stored.s3_ref.as_ref().unwrap().0.starts_with("s3-repair-"));
    }

    /// The user identity the repair tests' real Windows sync roots are
    /// registered under.
    const TEST_USER_SID: &str = "S-1-5-21-repair-fixture";

    /// The repair tests' real Windows sync root **and the temporary tree it
    /// names**. The teardown order is structural: the registration is always
    /// unregistered — and its Windows teardown proven settled — before the
    /// tree is deleted, on the success path and on every failure path, so no
    /// registration, presence check or root deletion can ever run against a
    /// root whose native teardown is still in flight. The teardown is the
    /// synchronous native unregister at the recorded root path: its answer
    /// is itself the settle proof, and a lookup at a just-removed root is
    /// never issued. A teardown that never settled keeps its tree instead of
    /// deleting it: a failed teardown surfaces as an error and the tree is
    /// left behind deliberately, never deleted under an unproven retirement.
    /// `Drop` is the failure-path fallback (best effort, also during
    /// unwinding): its body retries the unregistration and only then lets the
    /// tree go; the explicit [`SyncRootGuard::unregister`] and
    /// [`SyncRootGuard::close`] assert the results on the success path.
    struct SyncRootGuard {
        user_sid: String,
        connection: ConnectionId,
        root: std::path::PathBuf,
        live: bool,
        /// Some unregistration attempt failed to settle the Windows
        /// teardown. A later retry is never treated as certifying the
        /// outcome of the attempt that failed — its own answer describes
        /// only its own moment — so from then on the tree is kept, never
        /// deleted.
        unsettled: bool,
        directory: Option<tempfile::TempDir>,
    }

    impl SyncRootGuard {
        fn new(
            user_sid: &str,
            connection: ConnectionId,
            root: std::path::PathBuf,
            mut directory: tempfile::TempDir,
        ) -> Self {
            // Automatic deletion is disabled while the guard is armed: only
            // the explicit close path — after the unregister proof — may
            // delete the tree. A state unwrap or close that fails before that
            // explicit path must never leave an automatic drop deleting the
            // tree without the required proofs.
            directory.disable_cleanup(true);
            Self {
                user_sid: user_sid.to_owned(),
                connection,
                root,
                live: true,
                unsettled: false,
                directory: Some(directory),
            }
        }

        fn try_unregister(&self) -> Result<(), crate::sync::registry::AdmissionError> {
            // The fenced unregistration's own retirement proof is the gate:
            // an unproven native retirement keeps the tree, never deleting a
            // root a live sync root may still drive.
            let retirement = crate::sync::registry::unregister_connection(
                &self.user_sid,
                self.connection,
                &self.root,
            )?;
            if retirement.native_root_retired {
                Ok(())
            } else {
                Err(crate::sync::registry::AdmissionError::Registration)
            }
        }

        fn unregister(&mut self) -> Result<(), crate::sync::registry::AdmissionError> {
            let result = self.try_unregister();
            // A failed explicit call stays live so Drop retries it before the
            // temporary tree is removed — and marks the teardown unsettled:
            // its root tree is kept, never deleted under an unproven native
            // retirement.
            self.live = result.is_err();
            self.unsettled |= result.is_err();
            result
        }

        /// Deletes the fixture's tree — only after its registration is gone
        /// and its Windows teardown settled. A root whose teardown could not
        /// be proven settled keeps its tree: it is never deleted under a
        /// registration whose native retirement is unproven.
        fn close(&mut self) -> std::io::Result<()> {
            if self.live {
                let result = self.try_unregister();
                self.live = result.is_err();
                self.unsettled |= result.is_err();
                if self.live {
                    return Err(std::io::Error::other(
                        "the sync root registration could not be removed before deleting its root",
                    ));
                }
            }
            if self.unsettled {
                return Err(std::io::Error::other(
                    "the sync root teardown never settled; its root tree is kept",
                ));
            }
            // The explicit path: the teardown proofs succeeded, so the tree
            // may go.
            let mut directory = self
                .directory
                .take()
                .expect("the fixture tree is closed once");
            directory.disable_cleanup(false);
            directory.close()
        }
    }

    impl Drop for SyncRootGuard {
        fn drop(&mut self) {
            if self.live {
                let result = self.try_unregister();
                self.live = false;
                self.unsettled |= result.is_err();
            }
            // The tree (the `directory` field) drops only after this body
            // ran, so the unregistration above always precedes the root's
            // deletion — even while unwinding. A teardown that never settled
            // keeps its tree instead of deleting under a root whose native
            // retirement is unproven.
            if self.unsettled
                && let Some(directory) = self.directory.take()
            {
                tracing::error!(
                    path = %directory.path().display(),
                    "the sync root teardown never settled; its root tree is kept"
                );
                let _ = directory.keep();
            }
        }
    }

    /// A pause committed during the repair's installation wins over the pause
    /// intent captured before it: the repair reads the current durable pause
    /// intent under its admission lease, never the stale capture.
    #[tokio::test]
    async fn pause_committed_during_repair_installation_is_honored() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        // The provider opens this exact state itself for its runtime refresh;
        // one worker owns it before the temporary tree is removed.
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let repair_provider = provider.clone();
        let repair_profile = profile.clone();
        let repair_paths = paths.clone();
        let verifier = FakeVerifier::passing();
        let repair = tokio::spawn(async move {
            let inputs = RepairInputs {
                guard: crate::sync::registry::AdmissionGuard::always(),
                profile: &repair_profile,
                state: repair_provider.state.as_ref(),
                paths: &repair_paths,
            };
            execute_storage_repair(
                &inputs,
                &verifier,
                &*repair_provider,
                request(target, source),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the repair reaches its installation gate")
            .unwrap();

        // The Pause operation's durable commit — exactly the pause handler's
        // settings write — lands while the repair is parked at its
        // installation boundary. (The handler's runtime effect is serialized
        // against the installation by the same admission lease the repair
        // holds here; its durable commit is the intent that must win.)
        let account = provider
            .state
            .open_account(profile.account_key)
            .await
            .unwrap();
        account
            .set_settings(
                format!("connection/{target}/paused"),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();

        release_tx.send(()).unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), repair)
            .await
            .expect("the gated repair finishes")
            .unwrap()
            .unwrap();
        assert!(outcome.repaired, "the repair installed an active binding");
        let health = provider
            .engine
            .as_ref()
            .unwrap()
            .health(target)
            .await
            .unwrap();
        assert!(health.runtime.is_active());
        assert!(
            health.paused,
            "the pause committed during installation is honored, not the intent captured before it",
        );
        assert!(
            account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json
                .as_bool()
                .unwrap(),
            "the committed pause intent stands",
        );
        drop(account);

        // Join the provider's state worker before the temporary tree is
        // removed, then unregister the real sync root before its tree goes.
        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        assert!(
            crate::sync::registry::registration_present(TEST_USER_SID, target).unwrap(),
            "the repair registered the connection's real Windows sync root",
        );
        sync_root.unregister().unwrap();
        assert!(!crate::sync::registry::registration_present(TEST_USER_SID, target).unwrap());
        sync_root.close().unwrap();
    }

    /// A temporarily missing root makes the refresh inactive. The runtime the
    /// repair quiesced must not stay paused in memory behind that result while
    /// the durable pause setting is unpaused: the result restores it (or
    /// retires it), never leaves it paused.
    #[tokio::test]
    async fn inactive_repair_result_does_not_leave_the_existing_runtime_paused() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        // The provider opens this exact state itself for its runtime refresh;
        // one worker owns it before the temporary tree is removed.
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));

        // One existing runtime really driving its root, running (the durable
        // pause setting is absent = unpaused).
        let account = provider
            .state
            .open_account(profile.account_key)
            .await
            .unwrap();
        let record = account.get_connection(target).await.unwrap().unwrap();
        let root_item_id = record
            .config_json
            .get("root_item_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| value.parse::<ItemId>().ok())
            .unwrap();
        let remote = provider.remote_for(&record, &profile).unwrap();
        let cancel = provider.shutdown.child_token();
        let (_notifications, receiver) = tokio::sync::mpsc::channel(1);
        let runtime = crate::sync::ConnectionRuntime::start(
            crate::sync::ConnectionConfig {
                connection_id: target,
                workspace: record.binding.workspace_id,
                root_item_id,
                device_id: provider.device_id,
                root: record.root_path.clone(),
                staging_dir: paths
                    .account(profile.account_key)
                    .drive(record.binding.workspace_id)
                    .snapshots(),
                recovery_dir: paths.account(profile.account_key).recovery(),
                mode: record.mode,
                start_paused: false,
            },
            account.clone(),
            remote,
            Arc::new(provider.scheduler.clone()),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        // A live pump: this runtime really drives its root. Like the engine's
        // connect path it starts running, not paused.
        runtime.attach_pump_for_test().await;
        runtime.resume();
        provider
            .engine
            .as_ref()
            .unwrap()
            .insert_runtime_for_test(runtime, cancel)
            .await;

        // The root is temporarily missing while the repair runs.
        std::fs::remove_dir(&record.root_path).unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &profile,
            state: provider.state.as_ref(),
            paths: &paths,
        };
        let outcome = execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &*provider,
            request(target, source),
        )
        .await
        .unwrap();
        assert!(
            !outcome.repaired,
            "the inactive refresh result is reported honestly"
        );
        let health = provider
            .engine
            .as_ref()
            .unwrap()
            .health(target)
            .await
            .unwrap();
        assert!(
            health.runtime.is_active(),
            "the existing runtime is still the one installed"
        );
        assert!(
            !health.paused,
            "a temporarily missing root must not leave the existing runtime paused while the durable setting is unpaused",
        );
        drop(account);

        // Join the provider's state worker before the temporary tree is
        // removed, then unregister any sync root before its tree goes.
        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    /// A→B during quiesce is revalidated by the commit admission. The rejected
    /// repair never polls the credential/registry transaction, so A's durable
    /// connection and setup rows keep their original credential reference.
    #[tokio::test]
    async fn account_switch_during_repair_quiesce_changes_no_durable_credential() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));
        let account = provider
            .state
            .open_account(profile.account_key)
            .await
            .unwrap();
        let before = account.get_connection(target).await.unwrap().unwrap();
        let before_setup = provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let repair_provider = provider.clone();
        let repair_profile = profile.clone();
        let repair_paths = paths.clone();
        let verifier = FakeVerifier::passing();
        let repair = tokio::spawn(async move {
            let inputs = RepairInputs {
                guard: crate::sync::registry::AdmissionGuard::always(),
                profile: &repair_profile,
                state: repair_provider.state.as_ref(),
                paths: &repair_paths,
            };
            execute_storage_repair(
                &inputs,
                &verifier,
                &*repair_provider,
                request(target, source),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the repair reaches its post-quiesce boundary")
            .unwrap();
        let mut profile_b = profile.clone();
        profile_b.account_key =
            AccountKey::from_subject("https://huggingface.co", "repair-quiesce-account-b");
        profile_b.subject = "repair-quiesce-account-b".to_owned();
        provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(10), repair)
            .await
            .expect("the gated repair finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        let after = account.get_connection(target).await.unwrap().unwrap();
        assert_eq!(after.s3_ref, before.s3_ref);
        let after_setup = provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_setup.credential_ref, before_setup.credential_ref);
        assert_eq!(
            after_setup.probe_evidence_json,
            before_setup.probe_evidence_json
        );
        drop(account);

        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    /// An interactive A→B switch at the post-restore installation boundary
    /// makes the reserved repair obsolete before it can reconnect A's runtime.
    #[tokio::test]
    async fn account_switch_at_repair_installation_gate_does_not_install_old_runtime() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let repair_provider = provider.clone();
        let repair_profile = profile.clone();
        let repair_paths = paths.clone();
        let repair = tokio::spawn(async move {
            let inputs = RepairInputs {
                guard: crate::sync::registry::AdmissionGuard::always(),
                profile: &repair_profile,
                state: repair_provider.state.as_ref(),
                paths: &repair_paths,
            };
            execute_storage_repair(
                &inputs,
                &FakeVerifier::passing(),
                &*repair_provider,
                request(target, source),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the repair reaches its installation gate")
            .unwrap();

        let mut profile_b = profile.clone();
        profile_b.account_key =
            AccountKey::from_subject("https://huggingface.co", "repair-install-account-b");
        profile_b.subject = "repair-install-account-b".to_owned();
        provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(10), repair)
            .await
            .expect("the gated repair finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(
            provider
                .engine
                .as_ref()
                .unwrap()
                .health(target)
                .await
                .is_err(),
            "no old-account runtime was installed"
        );

        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    /// The abort/failure resume reads durable intent and then effects the
    /// runtime. A switch between those steps must not resume A under B.
    #[tokio::test]
    async fn account_switch_at_repair_failure_resume_gate_does_not_resume_old_runtime() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            ..
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));
        assert!(
            provider
                .refresh_connection_runtime(
                    &profile,
                    target,
                    &crate::sync::registry::AdmissionGuard::always()
                )
                .await
                .unwrap(),
            "the existing repair target starts with an active runtime"
        );
        let engine = provider.engine.clone().unwrap();
        engine.quiesce(target).await.unwrap();
        assert!(engine.health(target).await.unwrap().paused);

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let repair_provider = provider.clone();
        let account_key = profile.account_key;
        let restore = tokio::spawn(async move {
            RepairRuntime::restore_pause(
                &*repair_provider,
                account_key,
                target,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the failure resume reaches its post-intent gate")
            .unwrap();

        let mut profile_b = profile.clone();
        profile_b.account_key =
            AccountKey::from_subject("https://huggingface.co", "repair-resume-account-b");
        profile_b.subject = "repair-resume-account-b".to_owned();
        provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), restore)
            .await
            .expect("the gated failure resume finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        let health = engine.health(target).await.unwrap();
        assert!(
            health.paused,
            "the obsolete failure path never resumed A's runtime"
        );
        drop(health);
        drop(engine);

        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    #[tokio::test]
    async fn repair_retains_public_observation_and_user_pause_preference() {
        let fixture = fixture("bucket-public-repair").await;
        let account = fixture
            .state
            .open_account(fixture.profile.account_key)
            .await
            .unwrap();
        account
            .set_settings(
                format!("connection/{}/paused", fixture.target),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &fixture.profile,
            state: fixture.state.as_ref(),
            paths: &fixture.paths,
        };
        execute_storage_repair(
            &inputs,
            &FakeVerifier::passing_public(),
            &FakeRuntime::new(Ok(true)),
            request(fixture.target, fixture.source),
        )
        .await
        .expect("the verified repair commits");
        let record = account
            .get_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.config_json["visibility"], "public");
        assert_eq!(record.config_json["public_consent_required"], true);
        assert_eq!(
            account
                .settings(format!("connection/{}/paused", fixture.target))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "repair's visibility quiesce never rewrites user pause intent"
        );
        let setup = fixture
            .state
            .get_setup_by_connection(fixture.target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(setup.preview_json.unwrap()["visibility"], "public");
    }

    #[tokio::test]
    async fn held_inactive_resume_constructs_only_the_repaired_credential() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-resume-repair").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));
        provider
            .set_connections_paused_for(&profile, Some(*target.as_uuid()), true)
            .await
            .unwrap();
        let account = provider
            .state
            .open_account(profile.account_key)
            .await
            .unwrap();
        let retired = account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap()
            .s3_ref
            .unwrap();

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let resume_provider = provider.clone();
        let resume_profile = profile.clone();
        let resume = tokio::spawn(async move {
            resume_provider
                .set_connections_paused_for(&resume_profile, Some(*target.as_uuid()), false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("ordinary Resume holds before inactive runtime construction")
            .unwrap();

        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &profile,
            state: provider.state.as_ref(),
            paths: &paths,
        };
        execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(target, source),
        )
        .await
        .expect("repair completes while Resume is held");
        let replacement = account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap()
            .s3_ref
            .unwrap();
        assert_ne!(retired, replacement);
        let store = CredentialStore::open(
            paths
                .account(profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        // If Resume uses its pre-lease record, transport construction now
        // fails. The post-lease reload succeeds with the replacement alone.
        store
            .delete_record(&RecordName::new(&retired.0).unwrap())
            .unwrap();
        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), resume)
            .await
            .expect("the held Resume finishes")
            .unwrap()
            .unwrap();
        let health = provider
            .engine
            .as_ref()
            .unwrap()
            .health(target)
            .await
            .unwrap();
        assert!(health.runtime.is_active());
        assert!(!health.paused);
        drop(health);
        drop(account);

        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    #[tokio::test]
    async fn reverse_refresh_order_cannot_reinstall_the_older_repair_transport() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-reverse-refresh").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));
        let inputs = RepairInputs {
            guard: crate::sync::registry::AdmissionGuard::always(),
            profile: &profile,
            state: provider.state.as_ref(),
            paths: &paths,
        };
        execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(target, source),
        )
        .await
        .expect("repair A commits");
        let account = provider
            .state
            .open_account(profile.account_key)
            .await
            .unwrap();
        let reference_a = account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap()
            .s3_ref
            .unwrap();

        // A restores its pre-lease record and then waits. B commits and
        // completes its real refresh before A is allowed to continue.
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let refresh_a_provider = provider.clone();
        let refresh_a_profile = profile.clone();
        let refresh_a = tokio::spawn(async move {
            refresh_a_provider
                .refresh_connection_runtime(
                    &refresh_a_profile,
                    target,
                    &crate::sync::registry::AdmissionGuard::always(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("repair A reaches its pre-installation lease wait")
            .unwrap();
        execute_storage_repair(
            &inputs,
            &FakeVerifier::passing(),
            &FakeRuntime::new(Ok(true)),
            request(target, source),
        )
        .await
        .expect("repair B commits after A");
        assert!(
            provider
                .refresh_connection_runtime(
                    &profile,
                    target,
                    &crate::sync::registry::AdmissionGuard::always()
                )
                .await
                .unwrap(),
            "repair B's refresh completes before A's"
        );
        let reference_b = account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap()
            .s3_ref
            .unwrap();
        assert_ne!(reference_a, reference_b);

        // If A constructs a transport from its pre-lease record it now fails:
        // only the post-lease reload of B's current reference can succeed.
        let store = CredentialStore::open(
            paths
                .account(profile.account_key)
                .credentials()
                .to_path_buf(),
        )
        .unwrap();
        store
            .delete_record(&RecordName::new(&reference_a.0).unwrap())
            .unwrap();
        release_tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(10), refresh_a)
                .await
                .expect("repair A finishes after B")
                .unwrap()
                .unwrap(),
            "A installs the current B transport, never its stale A record"
        );
        assert!(
            provider
                .engine
                .as_ref()
                .unwrap()
                .health(target)
                .await
                .unwrap()
                .runtime
                .is_active()
        );
        drop(account);

        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    /// A repair's runtime refresh is one engine admission: it requires the
    /// reserved account's admission lease immediately before the runtime is
    /// installed and retains that lease through the resume. Sign-out takes the
    /// same lease, so it drains only after the repair's admission completes —
    /// never between the reconnect and the resume — and afterwards no runtime
    /// survives it.
    #[tokio::test]
    async fn sign_out_drains_after_a_gated_repair_installation_and_keeps_no_runtime() {
        let Fixture {
            _dir: directory,
            state,
            paths,
            profile,
            target,
            source,
        } = fixture("bucket-a").await;
        let mut sync_root = SyncRootGuard::new(
            TEST_USER_SID,
            target,
            directory.path().join(TARGET_ROOT_NAME),
            directory,
        );
        // The provider opens this exact state itself for its runtime refresh;
        // one worker owns it before the temporary tree is removed.
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        let provider = Provider::open(paths.clone(), TEST_USER_SID.to_owned())
            .await
            .unwrap();
        provider.switch_session_for_test(Some(profile.clone()));

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let repair_provider = provider.clone();
        let repair_profile = profile.clone();
        let repair_paths = paths.clone();
        let verifier = FakeVerifier::passing();
        let repair = tokio::spawn(async move {
            let inputs = RepairInputs {
                guard: crate::sync::registry::AdmissionGuard::always(),
                profile: &repair_profile,
                state: repair_provider.state.as_ref(),
                paths: &repair_paths,
            };
            execute_storage_repair(
                &inputs,
                &verifier,
                &*repair_provider,
                request(target, source),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the repair reaches its installation gate")
            .unwrap();

        // Real sign-out while the repair holds the admission lease at its
        // installation boundary: it must wait for the lease before draining.
        let signout_provider = provider.clone();
        let mut sign_out = tokio::spawn(async move { signout_provider.sign_out().await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut sign_out)
                .await
                .is_err(),
            "sign-out waits for the engine admission lease the repair holds",
        );

        release_tx.send(()).unwrap();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), repair)
            .await
            .expect("the gated repair finishes")
            .unwrap()
            .unwrap();
        assert!(
            outcome.repaired,
            "the repair installed and resumed its runtime under the lease"
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), sign_out)
            .await
            .expect("sign-out finishes once the lease is released")
            .unwrap()
            .unwrap();
        assert!(result.signed_out);
        assert!(
            provider
                .engine
                .as_ref()
                .unwrap()
                .health(target)
                .await
                .is_err(),
            "no runtime survives sign-out",
        );
        assert_eq!(*provider.engine_account.lock().await, None);

        // Join the provider's state worker before the temporary tree is removed.
        provider.drain().await.unwrap();
        let provider = Arc::try_unwrap(provider)
            .unwrap_or_else(|_| panic!("repair fixture still has a provider owner"));
        let Provider { state, engine, .. } = provider;
        drop(engine);
        let state = Arc::try_unwrap(state)
            .unwrap_or_else(|_| panic!("repair fixture still has a state owner"));
        state.close().await.unwrap();
        // The repair's real Windows sync root is unregistered before its
        // temporary tree is deleted.
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }
}
