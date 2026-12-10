//! Every native read and mutation is bound to the currently admitted account epoch.
use crate::{Provider, operations::error};
use hfdrive_core::ids::ItemId;
use hfdrive_core::storage::{BucketId, BucketName, Namespace, OwnerId, OwnerKind};
use hfdrive_hf::{
    BucketSummary, CreateBucket, NativeApi, NativeConfig, NativeControl, NativeError, OwnerLocator,
};
use hfdrive_protocol as wire;

/// Why a restored entry could not be connected.
#[derive(Debug)]
pub(crate) enum ConnectEntryFailure {
    /// The connection's durable row is gone under the engine's lifecycle
    /// lock: an unlink completed while this request waited. A confirmed
    /// removal — never a failure and never a success.
    Removed,
    /// The user's explicit Disconnect won while this request waited: a
    /// distinct disposition from a removal — never flattened into it and
    /// never an ordinary failure.
    Disconnected,
    /// An ordinary protocol failure.
    Failed(wire::ProtocolError),
}

#[derive(Clone, Copy)]
pub(crate) struct RestoredConnectOptions {
    pub(crate) replace: bool,
    pub(crate) release_after_connect: bool,
    pub(crate) marker_admission: Option<u64>,
}

struct ResumeAdmission {
    targeted: bool,
    marker_at_reservation: Option<u64>,
}

impl From<wire::ProtocolError> for ConnectEntryFailure {
    fn from(error: wire::ProtocolError) -> Self {
        ConnectEntryFailure::Failed(error)
    }
}

/// A queued mutation's interactive-activation fence. It is checked by the
/// state worker immediately before the durable mutation, not merely before
/// enqueueing the job.
/// Evidence captured together with the request's target at the IPC
/// reservation — before every wait — and carried into the handler unchanged.
/// A Disconnect landing after the reservation carries a newer marker revision
/// and wins; a same-account re-login advances the activation revision and
/// makes the request obsolete.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReservationEvidence {
    /// The activation revision the request was admitted under.
    pub(crate) activation_revision: u64,
    /// The disconnect marker revision the request admits for its target.
    pub(crate) marker_revision: Option<u64>,
}

impl ReservationEvidence {
    /// Captures the request's target marker revision and the activation
    /// revision **together at the IPC reservation** — before any wait — so a
    /// Disconnect landing after the reservation carries a newer marker
    /// revision and wins, and a same-account re-login advances the activation
    /// revision and makes the request obsolete before it installs or releases
    /// anything.
    pub(crate) async fn capture(
        provider: &Provider,
        request: &wire::Request,
        account: Option<&hfdrive_auth::AccountProfile>,
    ) -> Result<Self, wire::ProtocolError> {
        use wire::Request;
        let activation_revision = provider.auth.activation_revision();
        let target = match request {
            Request::Pause(pause) => pause.connection_id,
            Request::Resume(resume) => resume.connection_id,
            Request::Connect(connect) => match account {
                Some(profile) => {
                    let preview_id = hfdrive_core::ids::SetupId::from_uuid(connect.preview_id)
                        .map_err(|_| invalid("A nonzero preview identifier is required"))?;
                    provider
                        .find_preview(profile.account_key, preview_id)
                        .await
                        .ok()
                        .map(|setup| Some(*setup.connection_id.as_uuid()))
                }
                None => None,
            }
            .flatten(),
            _ => None,
        };
        let marker_revision = match (account, target) {
            (Some(profile), Some(id)) => {
                let connection_id = hfdrive_core::ids::ConnectionId::from_uuid(id)
                    .map_err(|_| invalid("A nonzero connection identifier is required"))?;
                provider
                    .state
                    .open_account(profile.account_key)
                    .await
                    .map_err(crate::operations::state_error)?
                    .settings(format!("connection/{connection_id}/disconnected"))
                    .await
                    .map_err(crate::operations::state_error)?
                    .filter(|row| row.value_json != serde_json::Value::Bool(false))
                    .map(|row| row.revision)
            }
            _ => None,
        };
        Ok(Self {
            activation_revision,
            marker_revision,
        })
    }

    /// A guard that pins this reservation's activation revision alongside the
    /// caller's own admission: a same-account re-login during any wait
    /// advances the revision and the request becomes obsolete instead of
    /// installing or releasing under a freshly captured one.
    pub(crate) fn pin_activation(
        &self,
        base: &crate::sync::registry::AdmissionGuard,
        auth: hfdrive_auth::AuthManager,
    ) -> crate::sync::registry::AdmissionGuard {
        let base = base.clone();
        let expected = self.activation_revision;
        crate::sync::registry::AdmissionGuard::new(move || {
            base.is_admitted() && auth.activation_revision() == expected
        })
    }
}

/// The account-commit admission captured for one mutation: its activation
/// revision is pinned at the IPC reservation, so a same-account re-login
/// during any wait makes the request obsolete instead of installing or
/// releasing a runtime under a newly captured revision.
#[derive(Clone)]
pub(crate) struct AccountCommitAdmission {
    auth: hfdrive_auth::AuthManager,
    revision: u64,
}

/// The effective session identity source shared by account admission and the
/// registration guards: the test-installed override when present (account
/// switch regressions), otherwise the auth manager's active profile.
/// Production never installs the override (the cell is `None` outside the
/// crate's own tests), so the guard observes exactly the session
/// `require_active_account` observes — admission is never weakened.
#[derive(Clone)]
pub(crate) struct SessionSource {
    auth: hfdrive_auth::AuthManager,
    override_profile:
        Option<std::sync::Arc<std::sync::Mutex<Option<hfdrive_auth::AccountProfile>>>>,
}

impl SessionSource {
    pub(crate) fn new(
        auth: hfdrive_auth::AuthManager,
        override_profile: Option<
            std::sync::Arc<std::sync::Mutex<Option<hfdrive_auth::AccountProfile>>>,
        >,
    ) -> Self {
        Self {
            auth,
            override_profile,
        }
    }

    fn effective(&self) -> Option<hfdrive_auth::AccountProfile> {
        if let Some(profile) = self
            .override_profile
            .as_ref()
            .and_then(|cell| cell.lock().unwrap_or_else(|p| p.into_inner()).clone())
        {
            return Some(profile);
        }
        self.auth.active_profile()
    }
}

impl AccountCommitAdmission {
    pub(crate) fn is_current(&self) -> bool {
        self.auth.activation_revision() == self.revision
    }

    /// The admission guard carried by one connection installation or repair
    /// through the Windows registration fence and the settings write: both
    /// recheck that this request's account is still the active one at the
    /// captured activation revision, so a login that advanced the revision
    /// while the request waited can neither register a root nor write
    /// settings. The session identity comes from the same source account
    /// admission uses.
    pub(crate) fn registration_guard(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
        session: SessionSource,
    ) -> crate::sync::registry::AdmissionGuard {
        let auth = self.auth.clone();
        let revision = self.revision;
        crate::sync::registry::AdmissionGuard::new(move || {
            // Order matters: the session lookup takes locks and can wait, so
            // the activation revision is read LAST — an account change during
            // the lookup is still observed here.
            session
                .effective()
                .is_some_and(|profile| profile.account_key == account_key)
                && auth.activation_revision() == revision
        })
    }
}

/// A task-scoped deterministic rendezvous inside the state worker's admission
/// predicate. It models the activation revision changing after the mutation
/// was enqueued without process-global test state or a real login flow.
#[cfg(test)]
struct ActivationCommitTestGate {
    reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    admitted: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl ActivationCommitTestGate {
    fn wait_and_is_current(&self) -> bool {
        if let Some(reached) = self
            .reached
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = reached.send(());
        }
        if let Some(release) = self
            .release
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            release.recv().unwrap();
        }
        self.admitted.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[cfg(test)]
tokio::task_local! {
    static ACTIVATION_COMMIT_TEST_GATE: std::sync::Arc<ActivationCommitTestGate>;
}

pub(crate) struct NativePublicationParts {
    pub control: NativeControl<crate::tokens::DurableTokens>,
    pub binding: Option<hfdrive_publication::PublicationBinding>,
    pub transport: Option<hfdrive_publication::S3Transport>,
}

impl Provider {
    pub(crate) fn native_control(
        &self,
        account: hfdrive_core::ids::AccountKey,
    ) -> NativeControl<crate::tokens::DurableTokens> {
        let endpoint = "https://huggingface.co".to_owned();
        #[cfg(test)]
        let endpoint = tests::preview_native_endpoint().unwrap_or(endpoint);
        let config = NativeConfig {
            endpoint,
            ..Default::default()
        };
        // Static construction cannot fail for this fixed endpoint and does not touch the network.
        let api = NativeApi::new_with_budget(
            self.tokens.clone(),
            account,
            config.endpoint.clone(),
            self.scheduler.wire_budget().clone(),
        )
        .unwrap_or_else(|_| unreachable!("fixed HF endpoint"));
        NativeControl::new(api, config)
    }

    pub(crate) fn native_parts(
        &self,
        connection: &hfdrive_state::ConnectionRecord,
        profile: &hfdrive_auth::AccountProfile,
    ) -> Result<NativePublicationParts, wire::ProtocolError> {
        if connection.account_key != profile.account_key
            || connection.binding.account_key != profile.account_key
        {
            return Err(error(
                wire::ProtocolErrorCode::PermissionDenied,
                "The connection belongs to a different account",
            ));
        }
        // A retired managed prefix or probe namespace is never dispatched as
        // an ordinary-bucket workspace.
        require_workspace_prefix(&connection.binding.prefix)?;
        let config = NativeConfig {
            endpoint: "https://huggingface.co".to_owned(),
            xet_cache_dir: self
                .paths
                .account(profile.account_key)
                .drive(connection.binding.workspace_id)
                .xet_cache(),
            ..Default::default()
        };
        let api = NativeApi::new_with_budget(
            self.tokens.clone(),
            profile.account_key,
            config.endpoint.clone(),
            self.scheduler.wire_budget().clone(),
        )
        .unwrap_or_else(|_| unreachable!("fixed HF endpoint"));
        let control = NativeControl::new(api, config);
        let (binding, transport) = if connection.mode == hfdrive_state::ConnectionMode::ReadOnly {
            (None, None)
        } else {
            match &connection.s3_ref {
                None => (None, None),
                Some(reference) => {
                    let identity = hfdrive_publication::AccountIdentity {
                        issuer: &profile.issuer,
                        subject: &profile.subject,
                    };
                    let binding = hfdrive_publication::PublicationBinding::new(
                        &connection.binding,
                        &identity,
                    )
                    .map_err(|_| {
                        error(
                            wire::ProtocolErrorCode::StorageSetupRequired,
                            "Publication identity does not match the connection",
                        )
                    })?;
                    let context = binding.protection_context(*connection.connection_id.as_uuid());
                    let entropy = context
                        .entropy(*connection.connection_id.as_uuid())
                        .map_err(|_| internal_credential())?;
                    let name = hfdrive_windows::credentials::RecordName::new(&reference.0)
                        .map_err(|_| internal_credential())?;
                    let store = hfdrive_windows::credentials::CredentialStore::open(
                        self.paths
                            .account(profile.account_key)
                            .credentials()
                            .to_path_buf(),
                    )
                    .map_err(|_| internal_credential())?;
                    let plaintext = store.load_record(&name, Some(&entropy)).map_err(|_| {
                        error(
                            wire::ProtocolErrorCode::StorageSetupRequired,
                            "Stored publication credentials must be configured again",
                        )
                    })?;
                    let record = hfdrive_publication::SupplementalCredentialRecord::decode(
                        plaintext.expose(),
                    )
                    .map_err(|_| internal_credential())?;
                    let transport = hfdrive_publication::S3Transport::bind(
                        &connection.binding,
                        &identity,
                        &record,
                        self.scheduler.wire_budget().clone(),
                    )
                    .map_err(|_| internal_credential())?;
                    (Some(binding), Some(transport))
                }
            }
        };
        Ok(NativePublicationParts {
            control,
            binding,
            transport,
        })
    }

    pub(crate) fn remote_for(
        &self,
        connection: &hfdrive_state::ConnectionRecord,
        profile: &hfdrive_auth::AccountProfile,
    ) -> Result<
        crate::sync::remote::LiveRemote<
            crate::tokens::DurableTokens,
            hfdrive_publication::S3Transport,
        >,
        wire::ProtocolError,
    > {
        let parts = self.native_parts(connection, profile)?;
        let native = parts
            .control
            .open_store(connection.binding.clone())
            .map_err(native_failure)?;
        let publication = match (parts.binding, parts.transport) {
            (Some(binding), Some(transport)) => Some(
                hfdrive_publication::coordinator::PublicationCoordinator::new(
                    binding,
                    native.clone(),
                    transport,
                )
                .map_err(|_| internal_credential())?,
            ),
            _ => None,
        };
        Ok(crate::sync::remote::LiveRemote::new(
            native,
            parts.control,
            publication,
        ))
    }

    /// Connects one restored connection entry with remote services freshly
    /// built from its durable binding and credentials. Shared by startup
    /// restore, explicit resume and storage repair so a reconnect never forks
    /// the config/services construction. `replace` drains any existing runtime
    /// first — required when the remote services themselves must change;
    /// without it an already active runtime keeps driving untouched.
    ///
    /// Installation always starts paused. Startup restore passes
    /// `release_after_connect = true` because it has no later release step;
    /// resume and repair keep it false so their own fenced release performs
    /// the first resume after revalidating the reserved account.
    pub(crate) async fn connect_restored_entry(
        &self,
        engine: &crate::sync::SyncEngine<
            crate::sync::remote::LiveRemote<
                crate::tokens::DurableTokens,
                hfdrive_publication::S3Transport,
            >,
        >,
        entry: &crate::sync::registry::RestoredConnection,
        profile: &hfdrive_auth::AccountProfile,
        options: RestoredConnectOptions,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), ConnectEntryFailure> {
        let RestoredConnectOptions {
            replace,
            release_after_connect,
            marker_admission,
        } = options;
        let remote = self.remote_for(&entry.record, profile)?;
        let account = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let drive = self
            .paths
            .account(profile.account_key)
            .drive(entry.record.binding.workspace_id);
        let config = crate::sync::ConnectionConfig {
            connection_id: entry.record.connection_id,
            workspace: entry.record.binding.workspace_id,
            root_item_id: entry.root_item_id,
            device_id: self.device_id,
            root: entry.record.root_path.clone(),
            staging_dir: drive.snapshots(),
            recovery_dir: self.paths.account(profile.account_key).recovery(),
            mode: entry.record.mode,
            start_paused: true,
        };
        let services = crate::sync::ConnectionServices {
            remote,
            root_item_id: entry.root_item_id,
        };
        // Remote construction and opening the account may await. Hold the
        // activation permit through installation and carry its revision fence
        // through the engine's map/drain waits to the registration effect.
        self.require_active_account(profile.account_key)?;
        let (_activation, admission) = self.admit_account_commit(profile.account_key).await?;
        // The request's own admission is revalidated right after the permit
        // acquisition: a login that advanced the activation revision while
        // this request waited makes it obsolete before anything installs.
        if !original.is_admitted() {
            return Err(account_activation_changed().into());
        }
        let account_key = profile.account_key;
        let fresh = admission.registration_guard(account_key, self.session_source());
        let original_registration = original.clone();
        let guard = crate::sync::registry::AdmissionGuard::new(move || {
            original_registration.is_admitted() && fresh.is_admitted()
        });
        let original_admit = original.clone();
        let admit = move || {
            self.require_active_account(account_key)
                .map_err(|_| crate::sync::EngineError::AccountChanged)?;
            if admission.is_current() && original_admit.is_admitted() {
                Ok(())
            } else {
                Err(crate::sync::EngineError::AccountChanged)
            }
        };
        let connected = if replace {
            engine
                .reconnect(
                    config,
                    services,
                    &entry.validated,
                    account.clone(),
                    admit,
                    guard,
                )
                .await
        } else {
            engine
                .connect_with_marker(
                    config,
                    services,
                    &entry.validated,
                    account.clone(),
                    admit,
                    guard,
                    marker_admission,
                )
                .await
        };
        drop(_activation);
        connected.map_err(|failure| {
            tracing::warn!(error = %failure, "restored connection admission failed");
            match failure {
                // A confirmed removal is its own outcome: never a failure the
                // whole-account restore would record and never a success.
                crate::sync::EngineError::ConnectionRemoved => ConnectEntryFailure::Removed,
                // A deliberate user disconnect is likewise skipped by the
                // background restore, never reconnected — and kept distinct
                // from a removal so the two dispositions never merge.
                crate::sync::EngineError::Disconnected => ConnectEntryFailure::Disconnected,
                failure => ConnectEntryFailure::Failed(engine_failure(failure)),
            }
        })?;
        // Installation itself may await while an interactive account switch
        // occurs. The runtime is still paused at this boundary; an obsolete
        // request is rejected before its authorized release can start it.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.reservation_gate).await;
        }
        self.require_active_account(profile.account_key)?;
        if release_after_connect {
            let paused = account
                .settings(format!("connection/{}/paused", entry.record.connection_id))
                .await
                .map_err(crate::operations::state_error)?
                .is_some_and(|row| row.value_json.as_bool() == Some(true));
            // The durable-intent read can await; only a still-reserved request
            // may perform startup restore's first resume. The removal /
            // disconnect classification runs even when no unpause is needed:
            // an unlink that completed after the installation but before this
            // lookup must never have its ID reported as restored.
            self.require_active_account(profile.account_key)?;
            if !paused {
                match self
                    .resume_reserved_connection(
                        engine,
                        profile.account_key,
                        entry.record.connection_id,
                        original,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(failure) => {
                        // One engine-side classification decides this
                        // boundary — the same evidence the no-unpause branch
                        // uses — and each disposition keeps its own outcome,
                        // never flattened into another.
                        let disposition = engine
                            .classify_member(&account, entry.record.connection_id)
                            .await
                            .map_err(|failure| {
                                ConnectEntryFailure::Failed(engine_failure(failure))
                            })?;
                        if !disposition.member && original.is_admitted() {
                            return Err(ConnectEntryFailure::Removed);
                        }
                        if disposition.disconnected {
                            return Err(ConnectEntryFailure::Disconnected);
                        }
                        return Err(ConnectEntryFailure::Failed(failure));
                    }
                }
            } else {
                // Even with no unpause needed the boundary classifies
                // membership, the disconnect disposition and the pump
                // liveness from **one** engine-side sample, so both branches
                // agree on the same evidence and a pump that stops while the
                // durable row still exists is never misreported as a removal.
                let disposition = engine
                    .classify_member(&account, entry.record.connection_id)
                    .await
                    .map_err(|failure| ConnectEntryFailure::Failed(engine_failure(failure)))?;
                if !disposition.member && original.is_admitted() {
                    return Err(ConnectEntryFailure::Removed);
                }
                if disposition.disconnected {
                    // A deliberate Disconnect keeps its own disposition,
                    // never flattened into a removal.
                    return Err(ConnectEntryFailure::Disconnected);
                }
                if !disposition.pumping {
                    return Err(ConnectEntryFailure::Failed(error(
                        wire::ProtocolErrorCode::Conflict,
                        "the connection is configured but its runtime is not active",
                    )));
                }
            }
        }
        // Before success: the request's own admission is still the one this
        // installation was authorized for.
        if !original.is_admitted() {
            return Err(account_activation_changed().into());
        }
        Ok(())
    }

    /// Revalidates that the account a request was captured for is still the
    /// active one. The active account can change while a request awaits, so
    /// this is re-checked at every effect: an account that is no longer active
    /// is obsolete and must never disconnect the active account's runtimes,
    /// admit or resume its own connections, or commit its durable resume.
    pub(crate) fn require_active_account(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> Result<(), wire::ProtocolError> {
        if self
            .active_profile()
            .is_some_and(|profile| profile.account_key == account_key)
        {
            Ok(())
        } else {
            Err(account_activation_changed())
        }
    }

    /// Admits one durable account mutation through its actual worker reply.
    /// Interactive activation takes the same permit; its revision changes
    /// before it waits, so a queued worker job can reject a displaced request
    /// before executing SQL.
    pub(crate) async fn admit_account_commit(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> Result<(tokio::sync::MutexGuard<'_, ()>, AccountCommitAdmission), wire::ProtocolError>
    {
        let permit = self.auth.activation_permit().await;
        self.require_active_account(account_key)?;
        let admission = AccountCommitAdmission {
            auth: self.auth.clone(),
            revision: self.auth.activation_revision(),
        };
        Ok((permit, admission))
    }

    /// The request's own admission guard, captured without a permit and
    /// carried through every reconnect and registration the request performs:
    /// a same-account login that advanced the activation revision during any
    /// of those waits makes the request obsolete instead of installing or
    /// starting under a newly captured revision.
    pub(crate) fn admission_guard(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> crate::sync::registry::AdmissionGuard {
        let admission = AccountCommitAdmission {
            auth: self.auth.clone(),
            revision: self.auth.activation_revision(),
        };
        admission.registration_guard(account_key, self.session_source())
    }

    /// Commits pause intent only if this request's activation admission is
    /// still current inside the state worker. The permit serializes the worker
    /// reply with interactive activation; `None` is a rejected mutation, never
    /// a successful write.
    async fn set_connection_pause_intent(
        &self,
        account: &hfdrive_state::AccountStore,
        connection: hfdrive_core::ids::ConnectionId,
        paused: bool,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        let account_key = account.account_key();
        let (_activation, admission) = self.admit_account_commit(account_key).await?;
        // The worker predicate carries the request's own admission: a
        // same-account login between the tentative resume and this write can
        // never make the last bulk member commit and report success instead
        // of rolling back.
        let write_guard = original.clone();
        #[cfg(test)]
        let test_gate = ACTIVATION_COMMIT_TEST_GATE
            .try_with(|gate| gate.clone())
            .ok();
        let committed = account
            .set_settings_if(
                format!("connection/{connection}/paused"),
                serde_json::Value::Bool(paused),
                None,
                move || {
                    #[cfg(test)]
                    if let Some(gate) = test_gate
                        && !gate.wait_and_is_current()
                    {
                        return false;
                    }
                    admission.is_current() && write_guard.is_admitted()
                },
            )
            .await
            .map_err(crate::operations::state_error)?;
        if committed.is_some() {
            Ok(())
        } else {
            Err(account_activation_changed())
        }
    }

    /// Resumes only while the reserved account is still active. The engine
    /// invokes this synchronous guard after its running-map and pump waits,
    /// immediately before the runtime's synchronous unpause.
    pub(crate) async fn resume_reserved_connection(
        &self,
        engine: &crate::sync::SyncEngine<
            crate::sync::remote::LiveRemote<
                crate::tokens::DurableTokens,
                hfdrive_publication::S3Transport,
            >,
        >,
        account_key: hfdrive_core::ids::AccountKey,
        connection: hfdrive_core::ids::ConnectionId,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        self.resume_reserved_connection_at_visibility(
            engine,
            account_key,
            connection,
            None,
            original,
        )
        .await
    }

    /// The final release fence runs after the engine's runtime-map and pump
    /// waits. Ordinary resumes refuse an outstanding Public consent; a Connect
    /// release additionally requires the exact revision accepted by its CAS to
    /// remain current. No preview can slip between this check and unpause.
    pub(crate) async fn resume_reserved_connection_at_visibility(
        &self,
        engine: &crate::sync::SyncEngine<
            crate::sync::remote::LiveRemote<
                crate::tokens::DurableTokens,
                hfdrive_publication::S3Transport,
            >,
        >,
        account_key: hfdrive_core::ids::AccountKey,
        connection: hfdrive_core::ids::ConnectionId,
        accepted_visibility_revision: Option<u64>,
        original: &crate::sync::registry::AdmissionGuard,
    ) -> Result<(), wire::ProtocolError> {
        let account = self
            .state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?;
        // Interactive activation is serialized from before the registry wait
        // through the synchronous unpause. Its revision is checked again after
        // the database reply, so even an activation that is only waiting for
        // this permit invalidates the release — and the request's own
        // admission, captured before its waits, is checked with it
        // immediately before the unpause: a same-account login after
        // installation can never authorize a release the request's earlier
        // guards already rejected.
        let (_activation, admission) = self.admit_account_commit(account_key).await?;
        engine
            .resume_guarded_async(connection, || async move {
                self.require_active_account(account_key)
                    .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                let (record, observed_release_revision) = account
                    .get_connection_for_runtime_release(connection)
                    .await?;
                #[cfg(test)]
                tests::hold_visibility_release_reply(connection).await;
                // A missing durable row is the confirmed removal — an unlink
                // finished while this release waited — and is its own
                // outcome, checked against the request's own admission before
                // it is ever mapped as one. A row that is present names a
                // stopped runtime, never a removal.
                let mut record = match record {
                    Some(record) => record,
                    None => {
                        if !original.is_admitted() {
                            return Err(crate::sync::EngineError::AccountChanged);
                        }
                        return Err(crate::sync::EngineError::ConnectionRemoved);
                    }
                };
                // A visibility writer acquires its permit before enqueueing and
                // then moves that guard into the worker job. Consequently no
                // writer can be queued ahead of this refresh while the read
                // permit is held: the single worker remains available, and a
                // canceled writer's queued guard is still released by its job.
                let release = hfdrive_state::acquire_runtime_release_permit().await;
                if hfdrive_state::runtime_release_revision() != observed_release_revision {
                    record = account
                        .get_connection(connection)
                        .await?
                        .ok_or(crate::sync::EngineError::ConnectionRemoved)?;
                }
                self.require_active_account(account_key)
                    .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                if !admission.is_current() || !original.is_admitted() {
                    return Err(crate::sync::EngineError::AccountChanged);
                }
                if public_consent_outstanding(&record) {
                    return Err(crate::sync::EngineError::PublicConsentRequired);
                }
                if let Some(expected) = accepted_visibility_revision {
                    let config = &record.config_json;
                    let current = config
                        .get("visibility_revision")
                        .and_then(serde_json::Value::as_u64);
                    let accepted = config
                        .get("accepted_visibility_revision")
                        .and_then(serde_json::Value::as_u64);
                    if current != Some(expected) || accepted != Some(expected) {
                        return Err(crate::sync::EngineError::VisibilityChanged);
                    }
                }
                Ok(release)
            })
            .await
            .map_err(engine_failure)
    }

    /// The engine drives one account's connections at a time: switching it to
    /// the admitted account drains the previous account's runtimes first.
    /// The reserved account is rechecked unconditionally right after the lease
    /// is acquired — never only on the switch path: the switch below is
    /// legitimate only while the requesting account is still the active one,
    /// and a request whose reservation went stale while it awaited the lease
    /// must never install anything, not even when the engine already points at
    /// its account. An obsolete account must never drain the active account's
    /// running connections to borrow the engine back.
    ///
    /// The returned ownership is the admission lease and must be held by the
    /// caller through its final admission and resume commit. Releasing it
    /// earlier lets a competing request drain this account's runtimes
    /// mid-request, after which this request would reinstall a runtime in the
    /// competing account's engine.
    pub(crate) async fn ensure_engine_account(
        &self,
        engine: &crate::sync::SyncEngine<
            crate::sync::remote::LiveRemote<
                crate::tokens::DurableTokens,
                hfdrive_publication::S3Transport,
            >,
        >,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> Result<
        tokio::sync::MutexGuard<'_, Option<hfdrive_core::ids::AccountKey>>,
        wire::ProtocolError,
    > {
        let mut engine_account = self.engine_account.lock().await;
        self.require_active_account(account_key)?;
        if *engine_account != Some(account_key) {
            engine.disconnect_all().await.map_err(engine_failure)?;
            *engine_account = Some(account_key);
        }
        Ok(engine_account)
    }

    /// Restores only the currently admitted account. Other accounts retain
    /// their registrations and work but cannot borrow this account's token epoch.
    pub async fn restore_connections(
        &self,
    ) -> Result<Vec<hfdrive_core::ids::ConnectionId>, wire::ProtocolError> {
        let Some(engine) = &self.engine else {
            return Ok(Vec::new());
        };
        let Some(profile) = self.active_profile() else {
            return Ok(Vec::new());
        };
        // The request's own admission is captured at request entry — before
        // the engine-account lease, the durable enumeration and every probe
        // wait — and carried through every member below: a same-account login
        // during those waits revokes the whole request instead of letting a
        // later member register or start under a newer revision it never
        // authorized.
        let guard = self.admission_guard(profile.account_key);
        // Engine account ownership is held through the final admission below:
        // a competing account must never drain these runtimes mid-restore and
        // receive this account's reinstall in its own engine.
        let _engine_account = self
            .ensure_engine_account(engine, profile.account_key)
            .await?;
        // A member the user explicitly disconnected is filtered before any
        // validation: an inaccessible disconnected root must never abort the
        // other drives, and the member is never reconnected by a background
        // restore. The disposition is durable, so a provider restart keeps
        // the decision.
        let mut connections = Vec::new();
        for record in self
            .state
            .reconcile_connections()
            .await
            .map_err(crate::operations::state_error)?
            .into_iter()
            .filter(|record| record.account_key == profile.account_key)
        {
            let disconnected = engine.is_disconnected(record.connection_id)
                || self
                    .state
                    .open_account(profile.account_key)
                    .await
                    .map_err(crate::operations::state_error)?
                    .settings(format!("connection/{}/disconnected", record.connection_id))
                    .await
                    .map_err(crate::operations::state_error)?
                    .is_some_and(|row| row.value_json != serde_json::Value::Bool(false));
            if !disconnected {
                connections.push(record);
            }
        }
        let restored = crate::sync::registry::restore_all_account_connections(
            &self.state,
            &connections,
            self.paths.base(),
            &self.user_sid,
        )
        .await
        .map_err(|failure| {
            tracing::warn!(error = %failure, "persisted connection restore failed");
            error(
                wire::ProtocolErrorCode::Conflict,
                "A persisted connection could not be restored safely",
            )
        })?;
        // Validation evidence is complete and no engine effect has happened
        // yet; a test can hold the restore at this boundary.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.admission_gate).await;
        }
        let mut ids = Vec::new();
        let mut first_error = None;
        for entry in restored {
            let connection_id = entry.record.connection_id;
            // The request's admission is revalidated at every member: a
            // revoked request stops the whole restore instead of continuing
            // with a newer revision it never authorized.
            if !guard.is_admitted() {
                return Err(account_activation_changed());
            }
            // A member the user explicitly disconnected is never reconnected
            // by a background restore — that would undo the disconnect.
            if engine.is_disconnected(connection_id) {
                tracing::warn!("skipping an explicitly disconnected connection");
                continue;
            }
            // A registry entry is not running unless its CFAPI runtime is
            // actually driving the root: a stale (missing, cancelled or
            // finished) entry is reconnected from its durable binding below.
            if engine
                .health(connection_id)
                .await
                .map(|health| health.runtime.is_active())
                .unwrap_or(false)
            {
                // An active runtime is not a proof of a healthy Windows
                // registration: for a runtime driving a connected sync root
                // the fenced registration — and its repair of a missing or
                // stale WinRT shell record — runs for every restored
                // connection, active or not, or a running connection keeps a
                // broken Explorer record while being reported restored. A
                // runtime that drives no connected sync root never acquires
                // one here. The activation permit and the account/revision
                // recheck are exactly the inactive path's: a switch observed
                // anywhere before the effect makes the whole request obsolete
                // before a single registration exists. The engine validates
                // membership and liveness under its connection registry lock
                // and holds it through the registration effect, so an unlink
                // racing this restore can never leave a registered root with
                // no connection row.
                self.require_active_account(profile.account_key)?;
                let (_activation, admission) =
                    self.admit_account_commit(profile.account_key).await?;
                let account_key = profile.account_key;
                let admit = {
                    let original = guard.clone();
                    move || {
                        self.require_active_account(account_key)
                            .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                        // The repair's predicates check the request's own
                        // admission alongside the permit-scoped fresh one:
                        // every outcome — including a healthy no-op and a
                        // removal — runs against the admission this request
                        // was authorized for.
                        if admission.is_current() && original.is_admitted() {
                            Ok(())
                        } else {
                            Err(crate::sync::EngineError::AccountChanged)
                        }
                    }
                };
                let account = self
                    .state
                    .open_account(profile.account_key)
                    .await
                    .map_err(crate::operations::state_error)?;
                let repaired = engine
                    .repair_active_registration(
                        &account,
                        connection_id,
                        &entry.validated,
                        admit,
                        guard.clone(),
                    )
                    .await;
                drop(_activation);
                match repaired {
                    Ok(
                        crate::sync::engine::RegistrationRepair::Reasserted
                        | crate::sync::engine::RegistrationRepair::Untouched,
                    ) => {
                        // Every outcome is checked against the request's own
                        // admission before it is reported.
                        if !guard.is_admitted() {
                            return Err(account_activation_changed());
                        }
                        ids.push(connection_id);
                        continue;
                    }
                    // The connection is still configured but its pump is no
                    // longer active (a failed unlink reinserts the entry with
                    // its durable row): it is never reported removed — it
                    // falls through to the membership-checked reconnect below,
                    // carrying this request's original admission: a login that
                    // advanced the activation revision while the repair waited
                    // makes the request obsolete instead of reconnecting under
                    // a newly captured one.
                    Ok(crate::sync::engine::RegistrationRepair::Stopped) => {
                        if !guard.is_admitted() {
                            return Err(account_activation_changed());
                        }
                    }
                    // The user explicitly disconnected this member while the
                    // restore waited: that decision wins and is not undone.
                    Ok(crate::sync::engine::RegistrationRepair::Disconnected) => continue,
                    // The runtime vanished under the lifecycle lock (an
                    // unlink removed it while this call waited): nothing was
                    // registered and the connection is not reported restored.
                    Ok(crate::sync::engine::RegistrationRepair::Removed) => {
                        tracing::warn!("restored connection was removed mid-restore");
                        continue;
                    }
                    // An account change obsoletes the whole request and is
                    // never replaced by a registration failure.
                    Err(crate::sync::EngineError::AccountChanged) => {
                        return Err(account_activation_changed());
                    }
                    Err(failure) => {
                        tracing::warn!(error = ?failure, "restored connection registration repair failed");
                        if first_error.is_none() {
                            first_error = Some(engine_failure(failure));
                        }
                        continue;
                    }
                }
            }
            // The reserved account is revalidated immediately before this
            // member's installation: a switch observed anywhere earlier makes
            // the request obsolete before a single registration or runtime
            // exists for it.
            self.require_active_account(profile.account_key)?;
            let result = self
                .connect_restored_entry(
                    engine,
                    &entry,
                    &profile,
                    RestoredConnectOptions {
                        replace: false,
                        release_after_connect: true,
                        marker_admission: None,
                    },
                    &guard,
                )
                .await;
            match result {
                Ok(()) => ids.push(connection_id),
                // An unlink that finished while this restore waited is a
                // confirmed removal, not a failure: the member is skipped
                // exactly like the active path does. Only that outcome is
                // suppressed — every other failure, including an obsolete
                // account, is recorded.
                Err(ConnectEntryFailure::Removed) => {
                    tracing::warn!("restored connection was removed mid-restore");
                }
                // A Disconnect that won while this restore waited is its own
                // disposition, never flattened into a removal and never
                // reconnected by the background restore.
                Err(ConnectEntryFailure::Disconnected) => {
                    tracing::warn!("restored connection was disconnected mid-restore");
                }
                Err(ConnectEntryFailure::Failed(error)) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            tracing::warn!(error = %error, "persisted connection engine connect failed");
            Err(error)
        } else {
            // The request's own admission is revalidated once more before the
            // restored set is reported: a final member that ran under a
            // revocation mid-wait can never be reported as success.
            if !guard.is_admitted() {
                return Err(account_activation_changed());
            }
            Ok(ids)
        }
    }

    /// Reloads the credential-bearing record only after every admission wait
    /// and proves the restored entry still names it before any reconnect: a
    /// repair that completed while the request was held must be the only
    /// transport the reconnected runtime can construct. Resume's
    /// initially-inactive branch and its configured-but-stopped repair
    /// outcome share this gate.
    async fn refresh_restored_entry(
        &self,
        account: &hfdrive_state::AccountStore,
        entry: &mut crate::sync::registry::RestoredConnection,
    ) -> Result<(), wire::ProtocolError> {
        let current = account
            .get_connection(entry.record.connection_id)
            .await
            .map_err(crate::operations::state_error)?
            .ok_or(crate::sync::EngineError::UnknownConnection)
            .map_err(engine_failure)?;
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
                "The connection's durable identity changed while resume was waiting",
            ));
        }
        entry.record = current;
        Ok(())
    }

    /// Resumes one connection only after this specific target is proven
    /// actively admitted and writable. A live pump is not proof of admission
    /// and a paused root may have lost write access while it was paused, so
    /// the target's own root and registration identity are revalidated here —
    /// never the whole account, whose unrelated members must not decide this
    /// target's outcome or replace its error. The restored entry is the
    /// admission evidence and is never discarded: an inactive or stale
    /// runtime is reconnected from it before resuming, and a target whose root
    /// missing is not admitted at all — it stays durably paused with its
    /// original failure. The result is what this call produced: `false` for a
    /// redundant resume of an already-running target, `true` when the call
    /// actually transitioned the target into running — the only transition a
    /// failed durable commit may roll back. The target shape selects which of
    /// the request's two one-shot test-gate windows is modeled here: a target
    /// resume parks at this validated-admission boundary, a bulk resume parks
    /// later, between the member's tentative resume and its durable commit.
    async fn resume_admitted_target(
        &self,
        engine: &crate::sync::SyncEngine<
            crate::sync::remote::LiveRemote<
                crate::tokens::DurableTokens,
                hfdrive_publication::S3Transport,
            >,
        >,
        account: &hfdrive_state::AccountStore,
        record: &hfdrive_state::ConnectionRecord,
        profile: &hfdrive_auth::AccountProfile,
        admission: ResumeAdmission,
        request_guard: &crate::sync::registry::AdmissionGuard,
    ) -> Result<Option<bool>, ConnectEntryFailure> {
        let ResumeAdmission {
            targeted: _targeted,
            marker_at_reservation,
        } = admission;
        // The disconnect marker revision was captured with the request's
        // **original target reservation** and is carried unchanged: no fresh
        // revision is read after the admission waits. The engine clears the
        // marker only while its revision still matches this capture (under
        // the lifecycle lock, immediately before publication): a Disconnect
        // that lands while the request works carries a newer revision and
        // wins there, so an explicit reconnect can never erase it.
        let admitted_marker = marker_at_reservation;
        // A member the user deliberately disconnected — durably or just in
        // memory — is skipped **before any root validation**: an offline
        // disconnected drive must never abort the request for later drives.
        // The skip is distinct from success — no durable write, no
        // publication, no result ID — so a bulk resume of other drives can
        // never report this one as resumed.
        if !_targeted {
            let disconnected = engine.is_disconnected(record.connection_id)
                || account
                    .settings(format!("connection/{}/disconnected", record.connection_id))
                    .await
                    .map_err(crate::operations::state_error)?
                    .is_some_and(|row| row.value_json != serde_json::Value::Bool(false));
            if disconnected {
                return Ok(None);
            }
        }
        let restored = crate::sync::registry::restore_connections(
            account,
            std::slice::from_ref(record),
            self.paths.base(),
            &self.user_sid,
        )
        .await
        .map_err(|failure| {
            tracing::warn!(error = %failure, connection = %record.connection_id, "resume target admission failed");
            engine_failure(crate::sync::EngineError::Admission(failure))
        })?;
        // The restored entries are the admission proof: this target is
        // admitted exactly when its own entry is among them. Restore skips a
        // missing root without an error, so an empty result is the original
        // evidence that the local root is unavailable — never a resume.
        let Some(mut entry) = restored.into_iter().next() else {
            return Err(ConnectEntryFailure::Failed(error(
                wire::ProtocolErrorCode::NotFound,
                "The local folder or volume is unavailable; restore it to resume synchronization",
            )));
        };
        // Admission is protected through the resume commit: the account this
        // request was captured for must still be active before anything is
        // admitted for it and again before the target is resumed. An account
        // switch anywhere in this span makes the request obsolete — never a
        // resume under a newer account's session.
        self.require_active_account(profile.account_key)?;
        // The request's own admission — captured once at request entry, before
        // the enumeration and every wait — is carried through every member of
        // a bulk resume: a same-account login during those waits revokes the
        // request instead of letting a later member resume under a newer
        // revision it never authorized.
        let guard = request_guard.clone();
        // Validation evidence is complete and no engine effect has happened
        // yet; a target resume parks its request at this boundary (a bulk
        // resume parks between the member's tentative resume and its durable
        // commit instead, so the one-shot gate models exactly one of the two
        // windows per request).
        #[cfg(test)]
        {
            if _targeted {
                self.hold_test_gate(&self.admission_gate).await;
            }
        }
        // Admission was proven above; a live pump proves only liveness, and an
        // inactive or stale registry entry is never a successful resume: the
        // specific root is reconnected from its durable binding first.
        let health = engine.health(record.connection_id).await.ok();
        let active = health
            .as_ref()
            .map(|health| health.runtime.is_active())
            .unwrap_or(false);
        if !active {
            // The caller holds the ordinary Resume engine lease. Reload the
            // credential-bearing record only now, after every admission wait:
            // a repair that completed while this request was held must be the
            // only transport this inactive runtime can construct.
            self.refresh_restored_entry(account, &mut entry).await?;
            self.require_active_account(profile.account_key)?;
            // The explicit reconnect admits the marker it captured at
            // admission; the engine clears it under the lifecycle lock
            // immediately before publication, and only at the exact revision
            // admitted here — a newer Disconnect wins instead of being
            // erased by this request.
            self.connect_restored_entry(
                engine,
                &entry,
                profile,
                RestoredConnectOptions {
                    replace: false,
                    release_after_connect: false,
                    marker_admission: if _targeted { admitted_marker } else { None },
                },
                &guard,
            )
            .await?;
        } else {
            // An active runtime is not proof of a healthy Windows
            // registration: for a runtime driving a connected sync root the
            // fenced re-assert runs before the unpause and its outcome
            // decides here — a configured-but-stopped entry is reconnected
            // from its durable binding through the membership-checked path,
            // a vanished one is never resumed, and a stale admission aborts
            // the resume untouched.
            self.require_active_account(profile.account_key)?;
            let (_activation, admission) = self.admit_account_commit(profile.account_key).await?;
            let account_key = profile.account_key;
            let admit = move || {
                self.require_active_account(account_key)
                    .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                if admission.is_current() {
                    Ok(())
                } else {
                    Err(crate::sync::EngineError::AccountChanged)
                }
            };
            let repaired = engine
                .repair_active_registration(
                    account,
                    record.connection_id,
                    &entry.validated,
                    admit,
                    guard.clone(),
                )
                .await;
            drop(_activation);
            match repaired {
                Ok(
                    crate::sync::engine::RegistrationRepair::Reasserted
                    | crate::sync::engine::RegistrationRepair::Untouched,
                ) => {}
                Ok(crate::sync::engine::RegistrationRepair::Stopped) => {
                    // The reconnect carries this request's original
                    // admission: a same-account login that advanced the
                    // activation revision while the repair waited makes the
                    // request obsolete instead of reconnecting under a newly
                    // captured one.
                    if !guard.is_admitted() {
                        return Err(account_activation_changed().into());
                    }
                    self.refresh_restored_entry(account, &mut entry).await?;
                    self.require_active_account(profile.account_key)?;
                    // The explicit reconnect admits the marker captured at
                    // admission; the engine clears it under the lifecycle
                    // lock immediately before publication at exactly that
                    // revision — a newer Disconnect wins.
                    self.connect_restored_entry(
                        engine,
                        &entry,
                        profile,
                        RestoredConnectOptions {
                            replace: false,
                            release_after_connect: false,
                            marker_admission: if _targeted { admitted_marker } else { None },
                        },
                        &guard,
                    )
                    .await?;
                }
                // Each disposition keeps its own outcome: a removal and a
                // Disconnect are never flattened together and never into an
                // unknown connection.
                Ok(crate::sync::engine::RegistrationRepair::Removed) => {
                    return Err(ConnectEntryFailure::Removed);
                }
                // The user disconnected the target while this resume waited:
                // the newer decision wins and the resume fails, never
                // reconnecting it.
                Ok(crate::sync::engine::RegistrationRepair::Disconnected) => {
                    return Err(ConnectEntryFailure::Disconnected);
                }
                Err(crate::sync::EngineError::AccountChanged) => {
                    return Err(account_activation_changed().into());
                }
                Err(failure) => {
                    return Err(match failure {
                        crate::sync::EngineError::ConnectionRemoved => ConnectEntryFailure::Removed,
                        crate::sync::EngineError::Disconnected => ConnectEntryFailure::Disconnected,
                        failure => ConnectEntryFailure::Failed(engine_failure(failure)),
                    });
                }
            }
        }
        self.require_active_account(profile.account_key)?;
        // Only current engine health identifies this request's actual
        // transition. Display/status history must never turn a redundant
        // resume into a rollback that newly pauses a running member.
        let transitioned_to_running = !active
            || engine
                .health(record.connection_id)
                .await
                .map(|health| !health.runtime.is_active() || health.paused)
                .unwrap_or(true);
        if transitioned_to_running {
            self.begin_status_resume_transition(record.connection_id, profile.account_key);
        }
        match self
            .resume_reserved_connection(engine, profile.account_key, record.connection_id, &guard)
            .await
        {
            Ok(()) => Ok(Some(transitioned_to_running)),
            Err(failure) => {
                if transitioned_to_running {
                    self.rollback_status_resume_transition(
                        record.connection_id,
                        profile.account_key,
                    );
                }
                Err(ConnectEntryFailure::Failed(failure))
            }
        }
    }

    /// The pause/resume control handler for the account reserved by the IPC
    /// mutation — never a second capture of whatever session is current by
    /// the time the handler runs. A switch away from the reserved account is
    /// rejected before any member effect — after enumeration, between bulk
    /// members, before any reconnect, and again after each durable pause
    /// write — including pause. Pause commits its durable intent before any
    /// runtime is touched: a switch observed after that write leaves the
    /// committed intent standing but touches no runtime and reports no
    /// success. Resume clears that intent only after the target is proven
    /// admitted, resumed and committed while the reserved account is still
    /// the active one, and a failed commit rolls back only the transition
    /// this request actually produced.
    /// Direct calls (status surfaces, tests) capture their evidence at the
    /// handler entry; the IPC dispatch uses [`Self::set_connections_paused_for_reserved`]
    /// with the evidence captured at the request's reservation.
    #[cfg(test)]
    pub(crate) async fn set_connections_paused_for(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        connection: Option<uuid::Uuid>,
        paused: bool,
    ) -> Result<Vec<uuid::Uuid>, wire::ProtocolError> {
        let evidence = ReservationEvidence::capture(
            self,
            &wire::Request::Pause(wire::PauseRequest {
                operation_id: uuid::Uuid::new_v4(),
                connection_id: connection,
            }),
            Some(profile),
        )
        .await?;
        self.set_connections_paused_for_reserved(profile, connection, paused, evidence)
            .await
    }

    pub(crate) async fn set_connections_paused_for_reserved(
        &self,
        profile: &hfdrive_auth::AccountProfile,
        connection: Option<uuid::Uuid>,
        paused: bool,
        evidence: ReservationEvidence,
    ) -> Result<Vec<uuid::Uuid>, wire::ProtocolError> {
        // The request is bound to the reserved account: a session switch
        // makes it obsolete before any member effect, including pause.
        self.require_active_account(profile.account_key)?;
        // The request's own admission is captured once at request entry and
        // **pinned to the activation revision captured with the reservation**:
        // a same-account re-login while the dispatched request parked makes it
        // obsolete before any member effect — including pause — instead of
        // letting an obsolete request change the pause intent or the runtime
        // under a freshly captured revision.
        let guard = evidence.pin_activation(
            &self.admission_guard(profile.account_key),
            self.auth.clone(),
        );
        let requested = connection
            .map(|id| {
                hfdrive_core::ids::ConnectionId::from_uuid(id)
                    .map_err(|_| invalid("A nonzero connection identifier is required"))
            })
            .transpose()?;
        let records = self
            .state
            .reconcile_connections()
            .await
            .map_err(crate::operations::state_error)?
            .into_iter()
            .filter(|record| {
                record.account_key == profile.account_key
                    && requested.is_none_or(|id| id == record.connection_id)
            })
            .collect::<Vec<_>>();
        // The disconnect marker revision the request admits was captured with
        // its **original target reservation** and is carried unchanged: no
        // fresh revision is read after the admission waits. The per-member
        // map covers the bulk shape (its members are only known after the
        // enumeration); the targeted shape uses the reservation's capture.
        let account_handle = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let mut marker_at_reservation = std::collections::HashMap::new();
        for record in &records {
            let revision = if requested.is_some() {
                evidence.marker_revision
            } else {
                account_handle
                    .settings(format!("connection/{}/disconnected", record.connection_id))
                    .await
                    .map_err(crate::operations::state_error)?
                    .filter(|row| row.value_json != serde_json::Value::Bool(false))
                    .map(|row| row.revision)
            };
            marker_at_reservation.insert(record.connection_id, revision);
        }
        if requested.is_some() && records.is_empty() {
            return Err(error(
                wire::ProtocolErrorCode::NotFound,
                "The connection does not exist for this account",
            ));
        }
        // The reserved account is revalidated after enumeration and before any
        // member effect: a session switch in that window makes the request
        // obsolete before a single member is touched. A direct handler call
        // can hold the request at this boundary; a dispatched mutation holds
        // the same gate earlier, at its reservation.
        #[cfg(test)]
        {
            self.hold_test_gate(&self.reservation_gate).await;
        }
        self.require_active_account(profile.account_key)?;
        let account = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let mut first_error = None;
        if paused {
            // Pause intent is durable before any runtime is touched: an
            // unavailable root keeps the intent without failing the request.
            // Account invalidation (sign-out) drains and re-points the engine
            // under this same admission lease, so the lease is held across the
            // pause members: these effects stay serialized against it.
            let _engine_account = self.engine_account.lock().await;
            for record in &records {
                // The reserved account is revalidated at every member effect:
                // between bulk members a switch makes the request obsolete
                // before the next member is touched.
                self.require_active_account(profile.account_key)?;
                self.set_connection_pause_intent(&account, record.connection_id, true, &guard)
                    .await?;
                // The reserved account is rechecked after the durable write,
                // and pause_guarded repeats the check after its running-map
                // wait, immediately before the synchronous runtime effect.
                // Interactive login can change the active account independently
                // of the engine lease. The committed pause intent may stand,
                // but an obsolete request touches no runtime and reports no
                // success.
                #[cfg(test)]
                {
                    // A target pause holds here — after its durable write and
                    // before its runtime pause effect. A bulk pause instead
                    // holds between members (below), so the one-shot gate
                    // models exactly one of the two windows per request.
                    if requested.is_some() {
                        self.hold_test_gate(&self.admission_gate).await;
                    }
                }
                self.require_active_account(profile.account_key)?;
                if let Some(engine) = &self.engine {
                    match engine
                        .pause_guarded(record.connection_id, || {
                            // The closure ends with the request's own
                            // admission (revision read last): a same-account
                            // re-login after the commit can never let the
                            // obsolete request publish a successful Pause.
                            self.require_active_account(profile.account_key)
                                .map_err(|_| crate::sync::EngineError::AccountChanged)?;
                            if !guard.is_admitted() {
                                return Err(crate::sync::EngineError::AccountChanged);
                            }
                            Ok(())
                        })
                        .await
                    {
                        Ok(()) | Err(crate::sync::EngineError::UnknownConnection) => {}
                        Err(error) => {
                            if first_error.is_none() {
                                first_error = Some(engine_failure(error));
                            }
                        }
                    }
                }
                if let Err(error) = self.publish_connection_control(record.clone()).await {
                    tracing::warn!(%error, "pause succeeded but its control-state publication failed");
                }
                // Between bulk members — after this member's effects and
                // before the next member's guard — a test can hold the request
                // to model a session switch in exactly that window.
                #[cfg(test)]
                {
                    self.hold_test_gate(&self.admission_gate).await;
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
            return Ok(records
                .into_iter()
                .map(|record| *record.connection_id.as_uuid())
                .collect());
        }
        // Resume clears the durable pause intent only after this specific
        // target is proven actively admitted and resumed: a live pump is not
        // proof of admission and a paused root may have lost write access
        // while it was paused. Each committed member is published before the
        // next member runs, so a later failure cannot leave earlier successes
        // paused in subscribers, and the request fails with the failing
        // member's own original error.
        // Engine account ownership is held through every member's final
        // admission and its durable resume commit below: a competing account
        // must never drain these runtimes mid-request and receive this
        // request's reinstall in its own engine. The lease is held even with
        // no engine, so account invalidation (sign-out) stays serialized
        // against the durable commits.
        let _engine_account = match &self.engine {
            Some(engine) => {
                self.ensure_engine_account(engine, profile.account_key)
                    .await?
            }
            None => self.engine_account.lock().await,
        };
        let mut resumed_ids = Vec::with_capacity(records.len());
        for record in &records {
            // The reserved account is revalidated at every member effect:
            // between bulk members a switch makes the request obsolete before
            // the next member's admission runs.
            self.require_active_account(profile.account_key)?;
            let Some(engine) = &self.engine else {
                return Err(engine_failure(crate::sync::EngineError::UnknownConnection));
            };
            let resumed = self
                .resume_admitted_target(
                    engine,
                    &account,
                    record,
                    profile,
                    ResumeAdmission {
                        targeted: requested.is_some(),
                        marker_at_reservation: marker_at_reservation
                            .get(&record.connection_id)
                            .copied()
                            .flatten(),
                    },
                    &guard,
                )
                .await;
            let resumed = match resumed {
                Ok(resumed) => resumed,
                Err(failure) => {
                    match failure {
                        // Only a **bulk** Resume omits a member whose typed
                        // Disconnect won while it waited — and only after the
                        // request's original admission is rechecked. A
                        // targeted request reports the Disconnect; a removal
                        // keeps its own outcome; an ordinary failure
                        // (registration, validation) always propagates and is
                        // never reported as batch success.
                        ConnectEntryFailure::Disconnected
                            if requested.is_none() && guard.is_admitted() =>
                        {
                            continue;
                        }
                        ConnectEntryFailure::Disconnected => {
                            return Err(error(
                                wire::ProtocolErrorCode::Conflict,
                                "the connection was disconnected while the resume was running",
                            ));
                        }
                        ConnectEntryFailure::Removed
                            if requested.is_none() && guard.is_admitted() =>
                        {
                            continue;
                        }
                        ConnectEntryFailure::Removed => {
                            return Err(error(
                                wire::ProtocolErrorCode::NotFound,
                                "The Connection is not running",
                            ));
                        }
                        ConnectEntryFailure::Failed(error) => return Err(error),
                    }
                }
            };
            let Some(transitioned_to_running) = resumed else {
                // A deliberately disconnected member is skipped by a bulk
                // resume — no durable write, no publication, no result ID. A
                // targeted request is the user's explicit reconnect of one
                // drive: its absence is reported, never an empty success.
                if requested.is_some() {
                    return Err(error(
                        wire::ProtocolErrorCode::NotFound,
                        "The Connection is not running",
                    ));
                }
                continue;
            };
            // The second one-shot window of this request: between the member's
            // tentative resume and its durable commit. A target resume already
            // parked at its validated-admission boundary above, so this models
            // the bulk shape's window — a test can switch the session in
            // exactly the span the tentative resume must be undone across.
            #[cfg(test)]
            {
                self.hold_test_gate(&self.admission_gate).await;
            }
            // The resume dispatch is held through its durable commit, and the
            // commit itself runs **inside the engine's lifecycle lock** after
            // a membership and disposition recheck there: a Disconnect or
            // unlink that finishes while this member waited is observed
            // before the write — `paused = false` is never recorded for a
            // drive the user disconnected or removed in that span, and a
            // permanent unlink can never receive an orphan setting. A commit
            // that fails is not a resume: only an actual transition into
            // running is rolled back — the final account-check or
            // settings-write failure restores the paused state, so live
            // synchronization never stays enabled while the durable pause
            // intent still says paused — and a failed redundant resume of an
            // already-running member never newly pauses it.
            // The membership/disposition recheck runs under the lifecycle
            // lock — the same lock the Disconnect records under — and the
            // lock is released before the durable write: the state worker's
            // round-trip may block behind concurrent health probes and
            // session switches, so holding the lifecycle lock across it would
            // deadlock them. The request's own admission — held through the
            // commit — guards the write, and a disposition or membership that
            // changed across it is caught by the post-write recheck and
            // skipped.
            let admission_result = self.admit_account_commit(profile.account_key).await;
            let committed = match admission_result {
                Err(error) => Err(error),
                Ok((activation, admission)) => {
                    // The commit body runs as one fallible block so every
                    // failure — including the `?`s below — reaches the
                    // commit's rollback instead of returning past it. The
                    // membership and disconnect-marker checks are part of the
                    // same SQLite transaction as the write, so a Disconnect
                    // or unlink landing in this span can never leave a wrong
                    // durable intent or an orphan setting behind.
                    async {
                        // The worker predicate carries the request's own
                        // admission — and the activation-commit test hook,
                        // whose wait belongs on the state worker's thread and
                        // never on the request's runtime.
                        let write_guard = guard.clone();
                        #[cfg(test)]
                        let test_gate = ACTIVATION_COMMIT_TEST_GATE
                            .try_with(|gate| gate.clone())
                            .ok();
                        let committed = account
                            .commit_resume_intent_if_member(record.connection_id, move || {
                                #[cfg(test)]
                                if let Some(gate) = test_gate
                                    && !gate.wait_and_is_current()
                                {
                                    return false;
                                }
                                admission.is_current() && write_guard.is_admitted()
                            })
                            .await
                            .map_err(crate::operations::state_error)?;
                        let _activation = activation;
                        // The transaction is the Resume commit point: a
                        // Disconnect landing after it runs its own effects
                        // and disposition, and this member is resumed. The
                        // distinct skip reasons travel out unchanged.
                        Ok(committed)
                    }
                    .await
                }
            };
            let removed_skip = matches!(&committed, Ok(hfdrive_state::PauseCommit::MemberRemoved));
            let committed = match committed {
                // The transaction is the Resume commit point: this member is
                // resumed and reported.
                Ok(hfdrive_state::PauseCommit::Written(_)) => Ok(()),
                Ok(hfdrive_state::PauseCommit::NotAdmitted) => Err(account_activation_changed()),
                Ok(
                    hfdrive_state::PauseCommit::MemberRemoved
                    | hfdrive_state::PauseCommit::MemberDisconnected,
                ) => {
                    // The member left (unlinked) or the user's Disconnect
                    // applies: nothing was written. The tentative unpause is
                    // undone exactly like a failed commit's, the member is
                    // skipped for a bulk request, and a targeted request
                    // reports the exact disposition — a removal is NotFound,
                    // a Disconnect is its own conflict — never an empty
                    // success and never one flattened into the other.
                    if transitioned_to_running {
                        match engine.pause(record.connection_id).await {
                            Ok(()) | Err(crate::sync::EngineError::UnknownConnection) => {}
                            Err(failure) => tracing::warn!(
                                %failure, connection = %record.connection_id,
                                "a skipped member could not restore the paused runtime state"
                            ),
                        }
                        self.rollback_status_resume_transition(
                            record.connection_id,
                            profile.account_key,
                        );
                    }
                    if requested.is_some() {
                        return Err(error(
                            if removed_skip {
                                wire::ProtocolErrorCode::NotFound
                            } else {
                                wire::ProtocolErrorCode::Conflict
                            },
                            if removed_skip {
                                "The Connection is not running"
                            } else {
                                "the connection was disconnected while the resume was running"
                            },
                        ));
                    }
                    continue;
                }
                Err(error) => Err(error),
            };
            if let Err(error) = committed {
                // The rollback undoes this request's own tentative resume: the
                // runtime is still protected by the admission lease held across
                // this loop, so it runs whether the commit failed at the final
                // account check or at the settings write. Requiring the
                // now-failed account check would leave live synchronization
                // running while the durable pause intent still says paused, and
                // the undo happens before any competing account can take the
                // engine over and drain this runtime. It runs only for an
                // actual transition into running and never replaces the failing
                // commit's own error.
                if transitioned_to_running {
                    match engine.pause(record.connection_id).await {
                        Ok(()) | Err(crate::sync::EngineError::UnknownConnection) => {}
                        Err(failure) => tracing::warn!(
                            %failure, connection = %record.connection_id,
                            "failed resume could not restore the paused runtime state"
                        ),
                    }
                    self.rollback_status_resume_transition(
                        record.connection_id,
                        profile.account_key,
                    );
                }
                return Err(error);
            }
            // The durable commit, not the fallible control projection, settles
            // the successful resume fence. A projection failure can no longer
            // leave a running drive displayed as indefinitely paused.
            self.commit_status_resume_transition(record.connection_id, profile.account_key);
            resumed_ids.push(*record.connection_id.as_uuid());
            if let Err(error) = self.publish_connection_control(record.clone()).await {
                tracing::warn!(%error, "resume succeeded but its control-state publication failed");
            }
        }
        Ok(resumed_ids)
    }

    pub(crate) fn current_account(
        &self,
    ) -> Result<hfdrive_auth::AccountProfile, wire::ProtocolError> {
        self.active_profile().ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::NeedsSignIn,
                "An authenticated account is required",
            )
        })
    }

    pub(crate) fn typed_binding(
        &self,
        binding: &wire::RemoteBinding,
    ) -> Result<hfdrive_core::storage::DriveBinding, wire::ProtocolError> {
        let account = self.current_account()?;
        let account_key = account.account_key;
        Ok(hfdrive_core::storage::DriveBinding {
            account_key,
            workspace_id: hfdrive_core::ids::WorkspaceId::from_uuid(binding.workspace_id)
                .map_err(|_| invalid("A nonzero workspace identifier is required"))?,
            bucket: hfdrive_core::storage::BucketBinding {
                owner_namespace: Namespace::new(binding.owner_namespace.clone())
                    .map_err(|_| invalid("Invalid canonical owner namespace"))?,
                owner_id: OwnerId::new(binding.owner_id.clone())
                    .map_err(|_| invalid("Invalid stable owner identifier"))?,
                owner_kind: match binding.owner_kind {
                    wire::OwnerKind::Personal => OwnerKind::Personal,
                    wire::OwnerKind::Organization => OwnerKind::Organization,
                },
                bucket_name: BucketName::new(binding.bucket.clone())
                    .map_err(|_| invalid("Invalid bucket name"))?,
                bucket_id: BucketId::new(binding.bucket_id.clone())
                    .map_err(|_| invalid("Invalid stable bucket identifier"))?,
            },
            // Normal workspaces are always bound to the one reserved namespace
            // `.hfdrive`; no request field can select another prefix.
            prefix: hfdrive_core::storage::RemotePrefix::workspace(),
        })
    }

    pub(crate) fn public_binding(
        binding: &hfdrive_core::storage::DriveBinding,
    ) -> wire::RemoteBinding {
        wire::RemoteBinding {
            owner_namespace: binding.bucket.owner_namespace.as_str().to_owned(),
            owner_id: binding.bucket.owner_id.as_str().to_owned(),
            owner_kind: match binding.bucket.owner_kind {
                OwnerKind::Personal => wire::OwnerKind::Personal,
                OwnerKind::Organization => wire::OwnerKind::Organization,
            },
            bucket: binding.bucket.bucket_name.as_str().to_owned(),
            bucket_id: binding.bucket.bucket_id.as_str().to_owned(),
            workspace_id: *binding.workspace_id.as_uuid(),
        }
    }

    fn locator(
        kind: wire::OwnerKind,
        id: &str,
        namespace: &str,
    ) -> Result<OwnerLocator, wire::ProtocolError> {
        Ok(OwnerLocator {
            owner_id: OwnerId::new(id.to_owned())
                .map_err(|_| invalid("Invalid stable owner identifier"))?,
            owner_kind: match kind {
                wire::OwnerKind::Personal => OwnerKind::Personal,
                wire::OwnerKind::Organization => OwnerKind::Organization,
            },
            claimed_namespace: Some(
                Namespace::new(namespace.to_owned())
                    .map_err(|_| invalid("Owner has no verified canonical namespace"))?,
            ),
        })
    }

    pub(crate) async fn list_owners(
        &self,
        request: wire::ListOwnersRequest,
    ) -> Result<wire::ListOwnersResult, wire::ProtocolError> {
        if !(1..=200).contains(&request.limit) {
            return Err(invalid("Owner page size must be between 1 and 200"));
        }
        let profile = self.current_account()?;
        let control = self.native_control(profile.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        let resolved = control
            .whoami_owners(&lease, &self.operations.cancellation)
            .await
            .map_err(native_failure)?;
        let mut items = Vec::with_capacity(resolved.len());
        for owner in resolved {
            items.push(wire::Owner {
                owner_kind: match owner.owner_kind {
                    OwnerKind::Personal => wire::OwnerKind::Personal,
                    OwnerKind::Organization => wire::OwnerKind::Organization,
                },
                owner_id: owner.owner_id.as_str().to_owned(),
                namespace: owner.namespace.as_ref().map(|ns| ns.as_str().to_owned()),
                display_name: owner.display_name,
                role: None,
                restrictions: Vec::new(),
                can_create: owner.namespace.is_some(),
            });
        }
        crate::account::owners(&profile, self.auth.snapshot().revision, &request, &items)
    }

    pub(crate) async fn list_buckets(
        &self,
        request: wire::ListBucketsRequest,
    ) -> Result<wire::ListBucketsResult, wire::ProtocolError> {
        if !(1..=200).contains(&request.limit) {
            return Err(invalid("Bucket page size must be between 1 and 200"));
        }
        let account = self.current_account()?;
        let control = self.native_control(account.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        let owner = self
            .resolve_namespace_owner(&control, &lease, &request.owner_namespace)
            .await?;
        let buckets = control
            .list_buckets(&lease, &owner.owner_ref(), &self.operations.cancellation)
            .await
            .map_err(native_failure)?;
        let start = bucket_cursor(
            &request.cursor,
            account.account_key,
            request.owner_namespace.as_bytes(),
            buckets.len(),
        )?;
        let end = start
            .saturating_add(request.limit as usize)
            .min(buckets.len());
        let items = buckets
            .get(start..end)
            .ok_or_else(|| invalid("Invalid bucket continuation cursor"))?
            .iter()
            .map(public_bucket)
            .collect();
        let next_cursor = (end < buckets.len()).then(|| {
            bucket_cursor_value(account.account_key, request.owner_namespace.as_bytes(), end)
        });
        Ok(wire::ListBucketsResult { items, next_cursor })
    }

    pub(crate) async fn create_bucket(
        &self,
        request: wire::CreateBucketRequest,
    ) -> Result<wire::CreateBucketResult, wire::ProtocolError> {
        let account = self.current_account()?;
        let control = self.native_control(account.account_key);
        let lease = control.capture_lease().map_err(native_failure)?;
        let locator = Self::locator(
            request.owner_kind,
            &request.owner_id,
            &request.owner_namespace,
        )?;
        let owner = control
            .verify_owner(&lease, &locator, &self.operations.cancellation)
            .await
            .map_err(native_failure)?;
        let name = BucketName::new(request.bucket_name.clone())
            .map_err(|_| invalid("Invalid bucket name"))?;
        let region = request
            .region
            .as_deref()
            .map(|region| match region {
                "us" => Ok(hfdrive_hf::BucketRegion::Us),
                "eu" => Ok(hfdrive_hf::BucketRegion::Eu),
                _ => Err(invalid("Unsupported bucket region")),
            })
            .transpose()?;
        let summary = control
            .create_bucket(
                &lease,
                &owner,
                &name,
                &CreateBucket {
                    region,
                    ..Default::default()
                },
                &self.operations.cancellation,
            )
            .await
            .map_err(native_failure)?;
        if let Some(binding) = self.pending_creation_binding(&request, &summary).await? {
            let Some(record) = self
                .state
                .get_setup(binding)
                .await
                .map_err(crate::operations::state_error)?
            else {
                return Err(error(
                    wire::ProtocolErrorCode::NotFound,
                    "The setup awaiting bucket creation is no longer present",
                ));
            };
            self.state
                .record_created_resources(
                    record.setup_id,
                    vec![hfdrive_state::CreatedResource {
                        kind: "bucket".to_owned(),
                        identity: summary.binding.bucket_id.to_string(),
                        note: Some(summary.binding.bucket_name.as_str().to_owned()),
                    }],
                )
                .await
                .map_err(crate::operations::state_error)?;
        }
        Ok(wire::CreateBucketResult {
            bucket: public_bucket(&summary),
            completed: true,
        })
    }

    async fn pending_creation_binding(
        &self,
        request: &wire::CreateBucketRequest,
        summary: &BucketSummary,
    ) -> Result<Option<hfdrive_core::ids::SetupId>, wire::ProtocolError> {
        let setups = self
            .state
            .list_setups(Some(self.current_account()?.account_key))
            .await
            .map_err(crate::operations::state_error)?;
        for setup in setups {
            if setup
                .bucket_creation_operation_id
                .as_ref()
                .map(|id| *id.as_uuid())
                == Some(request.operation_id)
                && setup.status == hfdrive_state::SetupStatus::Active
                && setup.binding.bucket.owner_id.as_str() == summary.binding.owner_id.as_str()
                && setup.binding.bucket.bucket_name.as_str() == summary.binding.bucket_name.as_str()
            {
                return Ok(Some(setup.setup_id));
            }
        }
        Ok(None)
    }

    async fn resolve_namespace_owner(
        &self,
        control: &NativeControl<crate::tokens::DurableTokens>,
        lease: &hfdrive_hf::NativeLease,
        namespace: &str,
    ) -> Result<hfdrive_hf::VerifiedOwner, wire::ProtocolError> {
        let owners = control
            .whoami_owners(lease, &self.operations.cancellation)
            .await
            .map_err(native_failure)?;
        let mut matching = owners.into_iter().filter(|owner| {
            owner
                .namespace
                .as_ref()
                .is_some_and(|ns| ns.as_str() == namespace)
        });
        let owner = matching.next().ok_or_else(|| {
            error(
                wire::ProtocolErrorCode::PermissionDenied,
                "The namespace is not a canonical owner of this account",
            )
        })?;
        if matching.next().is_some() {
            return Err(error(
                wire::ProtocolErrorCode::Conflict,
                "The namespace has ambiguous stable owner identities",
            ));
        }
        control
            .verify_owner(
                lease,
                &OwnerLocator {
                    owner_id: owner.owner_id,
                    owner_kind: owner.owner_kind,
                    claimed_namespace: owner.namespace,
                },
                &self.operations.cancellation,
            )
            .await
            .map_err(native_failure)
    }
}

pub(crate) fn public_bucket(summary: &BucketSummary) -> wire::Bucket {
    wire::Bucket {
        bucket_id: summary.binding.bucket_id.as_str().to_owned(),
        name: summary.binding.bucket_name.as_str().to_owned(),
        namespace: summary.binding.owner_namespace.as_str().to_owned(),
        visibility: if summary.private {
            wire::Visibility::Private
        } else {
            wire::Visibility::Public
        },
    }
}

fn bucket_cursor_value(
    account: hfdrive_core::ids::AccountKey,
    namespace: &[u8],
    offset: usize,
) -> String {
    format!("buckets-v1:{account}:{}:{offset}", hex::encode(namespace))
}

fn bucket_cursor(
    cursor: &Option<String>,
    account: hfdrive_core::ids::AccountKey,
    namespace: &[u8],
    total: usize,
) -> Result<usize, wire::ProtocolError> {
    let Some(cursor) = cursor else {
        return Ok(0);
    };
    let mut parts = cursor.split(':');
    if parts.next() != Some("buckets-v1")
        || parts.next() != Some(account.to_string().as_str())
        || parts.next() != Some(hex::encode(namespace).as_str())
    {
        return Err(invalid(
            "Bucket continuation cursor is not bound to this owner/account",
        ));
    }
    let offset = parts
        .next()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|_| parts.next().is_none())
        .ok_or_else(|| invalid("Invalid bucket continuation cursor"))?;
    if offset > total {
        return Err(error(
            wire::ProtocolErrorCode::Conflict,
            "Bucket listing changed; reload the first page",
        ));
    }
    Ok(offset)
}

pub(crate) fn invalid(message: &'static str) -> wire::ProtocolError {
    error(wire::ProtocolErrorCode::InvalidRequest, message)
}

fn account_activation_changed() -> wire::ProtocolError {
    error(
        wire::ProtocolErrorCode::Conflict,
        "The active account changed while the request was running; retry from the active account",
    )
}

/// Whether the durable visibility observation still lacks the consent needed
/// for a writable or read-only runtime release. The accepted revision is
/// deliberately separate from the observation revision: a Public preview that
/// lands after a replay CAS leaves a persistent mismatch even before any
/// rejected replay has a chance to record the explicit block flag.
pub(crate) fn public_consent_outstanding(record: &hfdrive_state::ConnectionRecord) -> bool {
    let config = &record.config_json;
    if config.get("visibility").and_then(serde_json::Value::as_str) != Some("public") {
        return false;
    }
    if config
        .get("public_consent_required")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return true;
    }
    let observed = config
        .get("visibility_revision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    config
        .get("accepted_visibility_revision")
        .and_then(serde_json::Value::as_u64)
        != Some(observed)
}

/// Normal connections are bound to the one reserved workspace namespace.
/// A persisted binding carrying an old managed prefix or a probe namespace is
/// never dispatched as if it were the new layout.
pub(crate) fn require_workspace_prefix(
    prefix: &hfdrive_core::storage::RemotePrefix,
) -> Result<(), wire::ProtocolError> {
    if prefix == &hfdrive_core::storage::RemotePrefix::workspace() {
        Ok(())
    } else {
        Err(error(
            wire::ProtocolErrorCode::UnsupportedFormat,
            "The stored connection uses a retired storage prefix; it is never dispatched as an ordinary-bucket workspace",
        ))
    }
}

pub(crate) fn engine_failure(error_value: crate::sync::EngineError) -> wire::ProtocolError {
    use crate::sync::{EngineError, registry::AdmissionError};
    match error_value {
        EngineError::UnknownConnection => error(
            wire::ProtocolErrorCode::NotFound,
            "The connection is not running",
        ),
        EngineError::ConnectionRemoved => error(
            wire::ProtocolErrorCode::NotFound,
            "The connection is not running",
        ),
        EngineError::Disconnected => error(
            wire::ProtocolErrorCode::Conflict,
            "the connection was disconnected while the request was running",
        ),
        EngineError::ProvisionalTeardown { refusal, .. } => {
            // The compound refusal keeps its inner refusal's code — the
            // caller's disposition is the refusal's, with the unsettled
            // teardown named in the message.
            let inner = engine_failure(*refusal);
            error(
                inner.code,
                "the refusal stands and its provisional teardown is unsettled; nothing was published",
            )
        }
        EngineError::ShuttingDown => error(
            wire::ProtocolErrorCode::Conflict,
            "The provider is shutting down; retry later",
        ),
        EngineError::UnknownConflict => error(
            wire::ProtocolErrorCode::NotFound,
            "The conflict or its preserved evidence is unavailable",
        ),
        EngineError::InvalidResolution => error(
            wire::ProtocolErrorCode::InvalidRequest,
            "The requested conflict resolution is not valid for this item",
        ),
        EngineError::Admission(AdmissionError::LocalRoot(reason)) => wire::ProtocolError {
            code: wire::ProtocolErrorCode::LocalRootInvalid,
            message: reason,
            retry_after_ms: None,
        },
        EngineError::Admission(AdmissionError::State(error)) | EngineError::State(error) => {
            crate::operations::state_error(error)
        }
        EngineError::Admission(_) => error(
            wire::ProtocolErrorCode::Conflict,
            "The connection root or registration conflicts with its persisted identity",
        ),
        EngineError::NeedsSignIn => {
            error(wire::ProtocolErrorCode::NeedsSignIn, "Sign-in is required")
        }
        EngineError::AccountChanged => error(
            wire::ProtocolErrorCode::Conflict,
            "The active account changed while the request was running; retry from the active account",
        ),
        EngineError::VisibilityChanged => error(
            wire::ProtocolErrorCode::Conflict,
            "A newer visibility review changed before runtime release; reconnect to observe it again",
        ),
        EngineError::PublicConsentRequired => error(
            wire::ProtocolErrorCode::Conflict,
            "The bucket is Public and its current files and retained history require explicit consent before synchronization can resume",
        ),
        EngineError::ReadOnly => error(
            wire::ProtocolErrorCode::ReadOnly,
            "The connection is read-only",
        ),
        EngineError::PreviewChanged => error(
            wire::ProtocolErrorCode::PreviewChanged,
            "Preview inputs changed; review the refreshed preview before removing anything",
        ),
        EngineError::UnlinkBlocked(blocked) => {
            // Preservation failures name the safe reason and, when known, the
            // exact files that must be preserved or resolved first; this is a
            // refusal to lose bytes, not a generic identity conflict.
            let mut message = format!("Unlink is blocked: {}", blocked.reason);
            if !blocked.files.is_empty() {
                message.push_str("; affected files were listed in the unlink preview");
            }
            wire::ProtocolError {
                code: wire::ProtocolErrorCode::Conflict,
                message,
                retry_after_ms: None,
            }
        }
        EngineError::Disconnect(_) => crate::operations::internal(),
        EngineError::Publish(_) => crate::operations::internal(),
    }
}

pub(crate) fn remote_failure(error_value: crate::sync::RemoteError) -> wire::ProtocolError {
    use crate::sync::RemoteError;
    let (code, message) = match error_value {
        RemoteError::NeedsSignIn => (wire::ProtocolErrorCode::NeedsSignIn, "Sign-in is required"),
        RemoteError::PermissionDenied => (
            wire::ProtocolErrorCode::PermissionDenied,
            "Remote access was denied",
        ),
        RemoteError::StorageSetupRequired => (
            wire::ProtocolErrorCode::StorageSetupRequired,
            "Supplemental publication setup is required",
        ),
        RemoteError::ReadOnly => (
            wire::ProtocolErrorCode::ReadOnly,
            "The connection is read-only",
        ),
        RemoteError::UnsupportedFormat => (
            wire::ProtocolErrorCode::UnsupportedFormat,
            "The remote format is unsupported",
        ),
        RemoteError::RemoteContentUnavailable => (
            wire::ProtocolErrorCode::RemoteContentUnavailable,
            "A referenced remote object is unavailable",
        ),
        RemoteError::Transport | RemoteError::SearchIncomplete => (
            wire::ProtocolErrorCode::Timeout,
            "Remote transport failed; inspect before retrying",
        ),
        RemoteError::RateLimited {
            retry_after_seconds,
        } => {
            return wire::ProtocolError {
                code: wire::ProtocolErrorCode::Busy,
                message: "Remote storage is rate limited".to_owned(),
                retry_after_ms: retry_after_seconds.and_then(|value| value.checked_mul(1000)),
            };
        }
        RemoteError::Cancelled => (
            wire::ProtocolErrorCode::Cancelled,
            "The remote operation was cancelled",
        ),
        RemoteError::SourceChanged => (
            wire::ProtocolErrorCode::Conflict,
            "The staged source changed",
        ),
        RemoteError::Rejected { .. } | RemoteError::InvalidResponse => (
            wire::ProtocolErrorCode::Internal,
            "The remote service rejected or invalidated the operation",
        ),
    };
    error(code, message)
}

fn internal_credential() -> wire::ProtocolError {
    error(
        wire::ProtocolErrorCode::StorageSetupRequired,
        "Publication credentials are not valid for this connection",
    )
}

pub(crate) fn native_failure(error_value: NativeError) -> wire::ProtocolError {
    use wire::ProtocolErrorCode as Code;
    let (code, message) = match error_value {
        NativeError::NeedsSignIn => (Code::NeedsSignIn, "Sign-in is required"),
        NativeError::PermissionDenied => (Code::PermissionDenied, "Storage access was denied"),
        NativeError::RemoteContentUnavailable => (
            Code::RemoteContentUnavailable,
            "Remote content is unavailable",
        ),
        NativeError::XetRequired => (Code::UnsupportedFormat, "Native Xet content is required"),
        NativeError::InvalidRange | NativeError::InvalidRequest { .. } => (
            Code::InvalidRequest,
            "The native storage request was rejected",
        ),
        NativeError::Cancelled => (Code::Cancelled, "The native operation was cancelled"),
        NativeError::RateLimited {
            retry_after_seconds,
        } => {
            return wire::ProtocolError {
                code: Code::Busy,
                message: "Native storage was rate limited".to_owned(),
                retry_after_ms: retry_after_seconds.and_then(|value| value.checked_mul(1000)),
            };
        }
        NativeError::Transport => (
            Code::Timeout,
            "Native transport failed; inspect the operation before retrying",
        ),
        NativeError::InvalidResponse | NativeError::TooManyEntries => (
            Code::Internal,
            "The native service response was invalid or exceeded its bound",
        ),
        NativeError::AlreadyExists => (
            Code::Conflict,
            "The bucket already exists; it was not adopted",
        ),
        NativeError::IdentityMismatch => (
            Code::Conflict,
            "The selected identity no longer matches the native service",
        ),
        NativeError::SourceChanged => (
            Code::Conflict,
            "The staged source changed; recapture is required",
        ),
    };
    error(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use hfdrive_core::ids::{ItemId, OperationId, WorkspaceId};
    use hfdrive_publication::probe::{ProbeMode, ProbeRequest};
    use hfdrive_state::{ConnectionMode, SetupDraft, StatePaths};

    fn activation_commit_gate() -> (
        Arc<ActivationCommitTestGate>,
        tokio::sync::oneshot::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        (
            Arc::new(ActivationCommitTestGate {
                reached: std::sync::Mutex::new(Some(reached_tx)),
                release: std::sync::Mutex::new(Some(release_rx)),
                admitted: std::sync::atomic::AtomicBool::new(true),
            }),
            reached_rx,
            release_tx,
        )
    }

    type ControlRuntime = crate::sync::controller::ConnectionRuntime<
        crate::sync::remote::LiveRemote<
            crate::tokens::DurableTokens,
            hfdrive_publication::S3Transport,
        >,
    >;

    fn rejected_envelope() -> hfdrive_auth::CredentialEnvelope {
        hfdrive_auth::CredentialEnvelope {
            schema: hfdrive_auth::store::ENVELOPE_SCHEMA,
            issuer: "https://huggingface.co".to_owned(),
            subject: "sync-fixture".to_owned(),
            namespace: "test-user".to_owned(),
            avatar_url: None,
            orgs: Vec::new(),
            granted_scopes: Some(vec!["openid".to_owned()]),
            covered_purpose: hfdrive_auth::LoginPurpose::WriteStorage,
            login_flow: hfdrive_auth::LoginFlow::Pkce,
            generation: 1,
            authorization_epoch: 1,
            lifetime_secs: 3_600,
            expires_at: 4_000_000_000,
            access_token: "resume-admission-fixture-not-a-live-token".to_owned(),
            refresh_token: None,
        }
    }

    /// Account B's installed durable state for mid-request switch tests.
    struct SecondAccount {
        key: hfdrive_core::ids::AccountKey,
        connection: hfdrive_core::ids::ConnectionId,
        workspace: WorkspaceId,
        root_item: ItemId,
        root: std::path::PathBuf,
        profile: hfdrive_auth::AccountProfile,
    }

    /// Declared after `Fixture`, this guard drops first during unwinding and
    /// retires its own root's registration. The temporary **tree** is never
    /// owned here: [`MultiRootCleanup`] keeps it and deletes it only when
    /// every tracked root — not just this one — showed a positive fenced
    /// retirement proof. A guard may still carry a tree for the standalone
    /// unwinding test; anything unsettled keeps it.
    struct SyncRootGuard {
        user_sid: String,
        connection: hfdrive_core::ids::ConnectionId,
        root: std::path::PathBuf,
        live: bool,
        unsettled: bool,
        directory: Option<tempfile::TempDir>,
        fail_unregister: bool,
    }

    impl SyncRootGuard {
        fn new(
            user_sid: &str,
            connection: hfdrive_core::ids::ConnectionId,
            root: std::path::PathBuf,
            directory: Option<tempfile::TempDir>,
        ) -> Self {
            // Automatic deletion is disabled while the guard is armed: only
            // the explicit close path — after the unregister proof — may
            // delete a tree this guard carries. A failed proof or an unwind
            // before it must never leave an automatic drop deleting the tree.
            let directory = directory.map(|mut directory| {
                directory.disable_cleanup(true);
                directory
            });
            Self {
                user_sid: user_sid.to_owned(),
                connection,
                root,
                live: true,
                unsettled: false,
                directory,
                fail_unregister: false,
            }
        }

        fn try_unregister(&self) -> Result<(), crate::sync::registry::AdmissionError> {
            if self.fail_unregister {
                return Err(crate::sync::registry::AdmissionError::Registration);
            }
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
            self.live = result.is_err();
            self.unsettled |= result.is_err();
            result
        }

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
            match self.directory.take() {
                Some(mut directory) => {
                    // The explicit path: the teardown proofs succeeded, so
                    // the tree may go.
                    directory.disable_cleanup(false);
                    directory.close()
                }
                // The tree is owned elsewhere and deleted only under every
                // tracked root's positive retirement proof.
                None => Ok(()),
            }
        }
    }

    impl Drop for SyncRootGuard {
        fn drop(&mut self) {
            if self.live {
                let result = self.try_unregister();
                self.live = false;
                self.unsettled |= result.is_err();
            }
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

    #[test]
    fn failed_native_unregister_during_unwind_retains_fixture_tree() {
        let directory = tempfile::tempdir().unwrap();
        let retained = directory.path().to_path_buf();
        let unwound = std::panic::catch_unwind(|| {
            let mut guard = SyncRootGuard::new(
                "S-1-5-21-unwind-fixture",
                hfdrive_core::ids::ConnectionId::new(),
                directory.path().join("root"),
                Some(directory),
            );
            guard.fail_unregister = true;
            panic!("exercise fixture cleanup during unwinding");
        });
        assert!(unwound.is_err());
        assert!(
            retained.is_dir(),
            "an unproven native teardown must retain its fixture tree"
        );
        // The injected failure never registered a real root, so the retained
        // test directory can be removed after its survival has been proven.
        std::fs::remove_dir_all(retained).unwrap();
    }

    thread_local! {
        static PREVIEW_NATIVE_ENDPOINT: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn preview_native_endpoint() -> Option<String> {
        PREVIEW_NATIVE_ENDPOINT.with(|endpoint| endpoint.borrow().clone())
    }

    struct PreviewEndpointGuard;

    impl Drop for PreviewEndpointGuard {
        fn drop(&mut self) {
            PREVIEW_NATIVE_ENDPOINT.with(|endpoint| endpoint.borrow_mut().take());
        }
    }

    fn use_preview_endpoint(endpoint: String) -> PreviewEndpointGuard {
        PREVIEW_NATIVE_ENDPOINT.with(|current| *current.borrow_mut() = Some(endpoint));
        PreviewEndpointGuard
    }

    type VisibilityReleaseGate = (
        hfdrive_core::ids::ConnectionId,
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    );
    static VISIBILITY_RELEASE_REPLY_GATE: std::sync::Mutex<Option<VisibilityReleaseGate>> =
        std::sync::Mutex::new(None);

    /// Holds delivery after the worker has read and stamped the release gate.
    /// A newer visibility write can still commit before the reply is released.
    pub(super) async fn hold_visibility_release_reply(connection: hfdrive_core::ids::ConnectionId) {
        let gate = {
            let mut gate = VISIBILITY_RELEASE_REPLY_GATE
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if gate
                .as_ref()
                .is_some_and(|(gated, _, _)| *gated == connection)
            {
                gate.take()
            } else {
                None
            }
        };
        if let Some((_, reached, release)) = gate {
            let _ = reached.send(());
            let _ = release.await;
        }
    }

    /// Read-only Hub fixture for one empty bucket. It lets the actual preview
    /// request proceed beyond root admission without any production I/O.
    struct PreviewServer {
        endpoint: String,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for PreviewServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn preview_server(binding: &hfdrive_core::storage::DriveBinding) -> PreviewServer {
        preview_server_with_policy(binding, false, false).await
    }

    async fn preview_server_with_policy(
        binding: &hfdrive_core::storage::DriveBinding,
        public: bool,
        fail_inventory: bool,
    ) -> PreviewServer {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let whoami = serde_json::json!({
            "type": "user",
            "id": binding.bucket.owner_id.as_str(),
            "name": binding.bucket.owner_namespace.as_str(),
            "orgs": [],
        })
        .to_string();
        let bucket = serde_json::json!({
            "_id": binding.bucket.bucket_id.as_str(),
            "id": format!(
                "{}/{}",
                binding.bucket.owner_namespace.as_str(),
                binding.bucket.bucket_name.as_str()
            ),
            "private": !public,
        })
        .to_string();
        let bucket_path = format!(
            "/api/buckets/{}/{}",
            binding.bucket.owner_namespace.as_str(),
            binding.bucket.bucket_name.as_str()
        );
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 2048];
                let header_end = loop {
                    let Ok(read) = socket.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(position) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        break position;
                    }
                };
                let head = String::from_utf8_lossy(&request[..header_end]);
                let mut parts = head.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (status, body) = if method == "GET" && path == "/api/whoami-v2" {
                    ("200 OK", whoami.clone())
                } else if method == "GET" && path == bucket_path.as_str() {
                    ("200 OK", bucket.clone())
                } else if method == "GET"
                    && path
                        .strip_prefix(bucket_path.as_str())
                        .is_some_and(|tail| tail.starts_with("/tree"))
                {
                    if fail_inventory {
                        ("500 Internal Server Error", "inventory failed".to_owned())
                    } else {
                        ("200 OK", "[]".to_owned())
                    }
                } else {
                    ("404 Not Found", String::new())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                if socket.write_all(response.as_bytes()).await.is_err() {
                    return;
                }
            }
        });
        PreviewServer { endpoint, task }
    }

    /// Armed at fixture construction — before any registration-capable
    /// operation — and dropped after everything else it owns. It tracks every
    /// root the fixture may register and deletes the temporary tree only when
    /// every tracked root showed a positive fenced retirement proof; an
    /// unwinding test that never proved retirement keeps the tree instead of
    /// deleting live registrations' directories.
    struct MultiRootCleanup {
        user_sid: String,
        tracked: std::sync::Mutex<Vec<(hfdrive_core::ids::ConnectionId, std::path::PathBuf)>>,
        root: std::path::PathBuf,
        directory: std::sync::Mutex<Option<tempfile::TempDir>>,
    }

    impl MultiRootCleanup {
        fn new(user_sid: &str, directory: tempfile::TempDir) -> Self {
            Self {
                user_sid: user_sid.to_owned(),
                tracked: std::sync::Mutex::new(Vec::new()),
                root: directory.path().to_path_buf(),
                directory: std::sync::Mutex::new(Some(directory)),
            }
        }

        /// The temporary tree's path — kept even after the tree is handed to
        /// a per-root guard, while the tree still exists.
        fn path(&self) -> &std::path::Path {
            &self.root
        }

        fn track(&self, connection: hfdrive_core::ids::ConnectionId, root: std::path::PathBuf) {
            self.tracked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((connection, root));
        }

        /// Unregisters every tracked root and deletes the tree only when each
        /// one showed a positive fenced retirement proof; otherwise the tree
        /// is retained and the unsettled roots are reported.
        fn settle(&self) -> Result<(), String> {
            let tracked = self
                .tracked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            let mut unsettled = Vec::new();
            for (connection, root) in &tracked {
                match crate::sync::registry::unregister_connection(
                    &self.user_sid,
                    *connection,
                    root,
                ) {
                    Ok(retirement) if retirement.native_root_retired => {}
                    Ok(_) => unsettled.push(format!("{} (retirement unproven)", root.display())),
                    Err(error) => unsettled.push(format!("{} ({error})", root.display())),
                }
            }
            let directory = self
                .directory
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take();
            if unsettled.is_empty() {
                if let Some(directory) = directory {
                    directory
                        .close()
                        .map_err(|error| format!("the tree could not be deleted: {error}"))?;
                }
                Ok(())
            } else {
                if let Some(directory) = directory {
                    let retained = directory.keep();
                    unsettled.push(format!("tree kept at {}", retained.display()));
                }
                Err(unsettled.join("; "))
            }
        }
    }

    impl Drop for MultiRootCleanup {
        fn drop(&mut self) {
            // Automatic deletion is permitted only on the explicit
            // post-drain/post-close path (`settle`): on an unwinding drop the
            // provider, the account stores and their SQLite workers may still
            // be open — field drop order alone cannot prove otherwise — so
            // the registrations are retired best-effort and the tree is
            // always retained here, never deleted under live handles.
            let tracked = self
                .tracked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            for (connection, root) in &tracked {
                if let Err(error) =
                    crate::sync::registry::unregister_connection(&self.user_sid, *connection, root)
                {
                    tracing::error!(
                        %error,
                        root = %root.display(),
                        "the fixture sync root teardown failed on unwind"
                    );
                }
            }
            if let Some(directory) = self
                .directory
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .take()
            {
                let retained = directory.keep();
                tracing::warn!(
                    path = %retained.display(),
                    "the fixture tree is retained on teardown; delete it manually"
                );
            }
        }
    }

    /// Two real connections on one account in deterministic order, with a
    /// provider whose engine registry holds one live runtime and one stale
    /// entry (installed without a CFAPI pump, exactly the residue of a root
    /// that stopped being driven).
    struct Fixture {
        cleanup: MultiRootCleanup,
        provider: Arc<Provider>,
        account: hfdrive_state::AccountStore,
        connections: Vec<hfdrive_core::ids::ConnectionId>,
        roots: Vec<std::path::PathBuf>,
        workspaces: Vec<WorkspaceId>,
        root_items: Vec<ItemId>,
        runtimes: std::collections::HashMap<hfdrive_core::ids::ConnectionId, Arc<ControlRuntime>>,
    }

    impl Fixture {
        async fn open() -> Self {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let paths = StatePaths::new(fixture.directory.path().join("state"));
            let key = fixture.account.account_key();
            let first = fixture
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .pop()
                .unwrap();
            let mut connections = vec![fixture.connection];
            let mut roots = vec![fixture.root.clone()];
            let mut workspaces = vec![fixture.workspace];
            let mut root_items = vec![fixture.root_item];
            let root = fixture.directory.path().join("drive-1");
            std::fs::create_dir(&root).unwrap();
            let workspace = WorkspaceId::new();
            let root_item = ItemId::new();
            let mut binding = first.binding.clone();
            binding.workspace_id = workspace;
            binding.bucket.bucket_id = BucketId::new("test-bucket-1".to_owned()).unwrap();
            binding.bucket.bucket_name = BucketName::new("test-bucket-1".to_owned()).unwrap();
            let setup = fixture
                .state
                .reserve_setup(SetupDraft {
                    operation_id: OperationId::new(),
                    account_key: key,
                    binding,
                    initialize: false,
                })
                .await
                .unwrap();
            fixture.state.attach_setup_preview(
                setup.setup_id,
                serde_json::json!({ "root_item_id": root_item.to_string(), "visibility": "private" }),
                root.clone(),
                ConnectionMode::Writable,
            ).await.unwrap();
            fixture.state.finalize_setup(setup.setup_id).await.unwrap();
            connections.push(setup.connection_id);
            roots.push(root);
            workspaces.push(workspace);
            root_items.push(root_item);

            let envelope = rejected_envelope();
            hfdrive_auth::AccountCredentialStore::open(paths.account(key).credentials(), key)
                .unwrap()
                .save(&envelope)
                .unwrap();
            fixture.state.select_account(key).await.unwrap();
            fixture.state.close().await.unwrap();
            let mut provider = Provider::open(paths.clone(), "S-1-5-21-fixture".to_owned())
                .await
                .unwrap();
            let auth = hfdrive_auth::AuthManager::new(
                hfdrive_auth::AuthConfig::production(),
                paths.base().to_path_buf(),
                None,
            );
            auth.restore_account(key).unwrap();
            let mutable = Arc::get_mut(&mut provider).unwrap();
            mutable.tokens = Arc::new(crate::tokens::DurableTokens::new(auth.clone()));
            mutable.auth = auth;
            *mutable.engine_account.lock().await = Some(key);
            // Deterministic member order (the healthy member is always first)
            // and no network visibility lookup.
            let raw = rusqlite::Connection::open(paths.account(key).database()).unwrap();
            for (index, connection) in connections.iter().enumerate() {
                raw.execute(
                    "UPDATE connections SET config_json = json_set(config_json, '$.visibility', 'private'), created_at_ms = ?2 WHERE connection_id = ?1",
                    rusqlite::params![connection.as_bytes().as_slice(), index as i64 + 1],
                ).unwrap();
            }
            drop(raw);
            let account = provider.state.open_account(key).await.unwrap();
            // Armed before the first registration-capable operation: every
            // root this fixture may register is tracked from the start.
            let cleanup = MultiRootCleanup::new(&provider.user_sid, fixture.directory);
            for (connection, root) in connections.iter().zip(&roots) {
                cleanup.track(*connection, root.clone());
            }
            Self {
                cleanup,
                provider,
                account,
                connections,
                roots,
                workspaces,
                root_items,
                runtimes: std::collections::HashMap::new(),
            }
        }

        /// Installs one member's runtime under the currently active account's
        /// remote services. The member starts running — the state the engine's
        /// connect path leaves a member in when it carries no durable pause
        /// intent — so pause and resume requests produce real runtime
        /// transitions instead of re-pausing an already paused member.
        async fn attach(&mut self, index: usize, live: bool) {
            self.attach_connection(
                self.account.clone(),
                self.connections[index],
                self.workspaces[index],
                self.root_items[index],
                self.roots[index].clone(),
                format!("{index}"),
                false,
                live,
            )
            .await;
        }

        /// Installs one connection runtime under the currently active
        /// account's remote services. `start_paused: false` starts the member
        /// actually running.
        #[allow(clippy::too_many_arguments)]
        async fn attach_connection(
            &mut self,
            account: hfdrive_state::AccountStore,
            connection: hfdrive_core::ids::ConnectionId,
            workspace: WorkspaceId,
            root_item: ItemId,
            root: std::path::PathBuf,
            label: String,
            start_paused: bool,
            live: bool,
        ) {
            let record = self
                .provider
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .into_iter()
                .find(|record| record.connection_id == connection)
                .unwrap();
            let remote = self
                .provider
                .remote_for(&record, &self.provider.current_account().unwrap())
                .unwrap();
            let cancel = self.provider.shutdown.child_token();
            let (_notifications, receiver) = tokio::sync::mpsc::channel(1);
            let runtime = crate::sync::controller::ConnectionRuntime::start(
                crate::sync::controller::ConnectionConfig {
                    connection_id: connection,
                    workspace,
                    root_item_id: root_item,
                    device_id: self.provider.device_id,
                    root,
                    staging_dir: self.cleanup.path().join(format!("snapshots-{label}")),
                    recovery_dir: self.cleanup.path().join(format!("recovery-{label}")),
                    mode: ConnectionMode::Writable,
                    start_paused,
                },
                account,
                remote,
                Arc::new(self.provider.scheduler.clone()),
                Arc::new(crate::sync::activity::ActivityRegistry::new()),
                cancel.clone(),
                receiver,
            );
            if live {
                // A live pump: this runtime really drives its root.
                runtime.attach_pump_for_test().await;
            }
            if !start_paused {
                // A runtime always starts paused; the engine's connect path
                // resumes it explicitly after the durable pause state is
                // loaded. Mirror that here so `start_paused: false` really
                // starts the member running.
                runtime.resume();
            }
            // Without a pump the installed entry is stale from the start.
            self.provider
                .engine
                .as_ref()
                .unwrap()
                .insert_runtime_for_test(runtime.clone(), cancel)
                .await;
            self.runtimes.insert(connection, runtime);
        }

        /// Account B's durable state — account row, one real connection and
        /// its saved credential record — without touching the session or the
        /// engine: the test decides when the session switches and when B
        /// borrows the engine.
        async fn install_second_account(&self) -> SecondAccount {
            use hfdrive_core::ids::AccountKey;
            let key = AccountKey::from_subject("https://huggingface.co", "resume-account-b");
            self.provider
                .state
                .record_account(hfdrive_state::AccountRecord {
                    account_key: key,
                    issuer: "https://huggingface.co".to_owned(),
                    subject: "resume-account-b".to_owned(),
                    namespace: "test-user".to_owned(),
                    credential_ref: hfdrive_state::CredentialRef("oauth.hfdcred".to_owned()),
                    auth_epoch: 1,
                    status: hfdrive_state::AccountStatus::Active,
                })
                .await
                .unwrap();
            let first = self
                .provider
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .into_iter()
                .find(|record| record.connection_id == self.connections[0])
                .unwrap();
            let mut binding = first.binding.clone();
            binding.account_key = key;
            binding.workspace_id = WorkspaceId::new();
            binding.bucket.bucket_id = BucketId::new("resume-account-b-bucket".to_owned()).unwrap();
            binding.bucket.bucket_name =
                BucketName::new("resume-account-b-bucket".to_owned()).unwrap();
            let root = self.cleanup.path().join("account-b-root");
            std::fs::create_dir(&root).unwrap();
            let root_item = ItemId::new();
            let setup = self
                .provider
                .state
                .reserve_setup(SetupDraft {
                    operation_id: OperationId::new(),
                    account_key: key,
                    binding: binding.clone(),
                    initialize: false,
                })
                .await
                .unwrap();
            self.provider.state.attach_setup_preview(
                setup.setup_id,
                serde_json::json!({ "root_item_id": root_item.to_string(), "visibility": "private" }),
                root.clone(),
                ConnectionMode::Writable,
            ).await.unwrap();
            self.provider
                .state
                .finalize_setup(setup.setup_id)
                .await
                .unwrap();
            let mut envelope = rejected_envelope();
            envelope.subject = "resume-account-b".to_owned();
            envelope.access_token = "resume-account-b-fixture-not-a-live-token".to_owned();
            hfdrive_auth::AccountCredentialStore::open(
                self.provider.paths.account(key).credentials(),
                key,
            )
            .unwrap()
            .save(&envelope)
            .unwrap();
            let auth = hfdrive_auth::AuthManager::new(
                hfdrive_auth::AuthConfig::production(),
                self.provider.paths.base().to_path_buf(),
                None,
            );
            let profile = auth.restore_account(key).unwrap();
            self.cleanup.track(setup.connection_id, root.clone());
            SecondAccount {
                key,
                connection: setup.connection_id,
                workspace: binding.workspace_id,
                root_item,
                root,
                profile,
            }
        }

        /// Installs account B with one real connection, then switches the
        /// session to B mid-test: B's profile becomes the active one, the
        /// engine is re-pointed at B exactly as the account restore path does,
        /// and B's connection starts running. That is the same observable
        /// state a completed sign-in for B leaves behind, produced
        /// deterministically without a live login.
        async fn switch_to_second_account(
            &mut self,
        ) -> (
            hfdrive_core::ids::AccountKey,
            hfdrive_core::ids::ConnectionId,
        ) {
            let second = self.install_second_account().await;
            // The session switch: the provider now belongs to B.
            let auth = hfdrive_auth::AuthManager::new(
                hfdrive_auth::AuthConfig::production(),
                self.provider.paths.base().to_path_buf(),
                None,
            );
            auth.restore_account(second.key).unwrap();
            Arc::get_mut(&mut self.provider).unwrap().auth = auth;
            // B takes over the engine, then its connection starts running.
            let engine = self.provider.engine.clone().unwrap();
            let engine_account = self
                .provider
                .ensure_engine_account(&engine, second.key)
                .await
                .unwrap();
            drop(engine_account);
            self.attach_connection(
                self.provider.state.open_account(second.key).await.unwrap(),
                second.connection,
                second.workspace,
                second.root_item,
                second.root.clone(),
                "account-b".to_owned(),
                false,
                true,
            )
            .await;
            (second.key, second.connection)
        }

        async fn close(self) {
            self.provider.drain().await.unwrap();
            // The status residency walk leaves a retained aggregate reader —
            // its own account handle and StateStore worker — cached in the
            // publication evidence. Join that worker before TempDir removal,
            // exactly like the control and status fixtures.
            self.provider.close_aggregate_readers_for_test().await;
            let Self {
                cleanup,
                provider,
                account,
                runtimes,
                ..
            } = self;
            drop(runtimes);
            drop(account);
            let provider = match Arc::try_unwrap(provider) {
                Ok(provider) => provider,
                Err(_) => panic!("storage fixture still has a provider owner"),
            };
            let Provider { state, engine, .. } = provider;
            drop(engine);
            let state = match Arc::try_unwrap(state) {
                Ok(state) => state,
                Err(_) => panic!("storage fixture still has a state owner"),
            };
            // Drain and join SQLite rather than relying on its detached Drop
            // shutdown while TempDir removes the files underneath it.
            state.close().await.unwrap();
            // Per-root teardown gate: every tracked root must show a positive
            // fenced retirement proof before the tree is deleted; an unproven
            // teardown keeps the tree and fails the test.
            if let Err(unsettled) = cleanup.settle() {
                panic!("the fixture sync root teardown never settled: {unsettled}");
            }
        }
    }

    /// Bulk resume over a healthy first member and a second member whose root
    /// is missing while a stale engine registry entry still names it. A stale
    /// entry is not proof of admission: the second member's durable pause is
    /// never cleared, the request fails with that member's own error, and the
    /// earlier successful member stays committed and published.
    #[tokio::test]
    async fn bulk_resume_keeps_pause_for_a_missing_root_with_a_stale_registry_entry() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, false).await;
        let profile = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .set_connections_paused_for(&profile, None, true)
            .await
            .unwrap();
        std::fs::remove_dir(&fixture.roots[1]).unwrap();

        let failure = fixture
            .provider
            .set_connections_paused_for(&profile, None, false)
            .await
            .unwrap_err();

        assert_eq!(failure.code, wire::ProtocolErrorCode::NotFound);
        assert_eq!(
            failure.message,
            "The local folder or volume is unavailable; restore it to resume synchronization",
            "the failing member's own original error is preserved"
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false),
            "the earlier successful member is committed"
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[1]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "a stale registry entry over a missing root never clears durable pause"
        );
        let snapshot = fixture.provider.status.borrow().connections.clone();
        let first = snapshot
            .iter()
            .find(|status| status.connection_id == *fixture.connections[0].as_uuid())
            .unwrap();
        assert_ne!(first.state, wire::ConnectionState::WriteSyncPaused);
        assert_ne!(first.capability, wire::CapabilityState::WriteSyncPaused);
        let second = snapshot
            .iter()
            .find(|status| status.connection_id == *fixture.connections[1].as_uuid())
            .unwrap();
        assert_eq!(second.capability, wire::CapabilityState::WriteSyncPaused);
        fixture.close().await;
    }

    /// A resume request captures account A before its first await, then the
    /// session switches to account B before the request reaches the engine. A
    /// resume admitted for the obsolete account must neither disconnect B's
    /// running connection nor select A's account again, and it must commit
    /// nothing for A: B remains running and A's durable pause remains set.
    #[tokio::test]
    async fn resume_captured_before_an_account_switch_cannot_disconnect_the_new_account() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, None, true)
            .await
            .unwrap();
        // The request's capture: the account active before any await.

        // The switch: B becomes the active account and starts running.
        let (b_key, b_connection) = fixture.switch_to_second_account().await;

        let failure = fixture
            .provider
            .set_connections_paused_for(&profile_a, None, false)
            .await
            .unwrap_err();

        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        // B remains running: the engine was never drained or re-pointed at A.
        assert_eq!(*fixture.provider.engine_account.lock().await, Some(b_key));
        let engine = fixture.provider.engine.clone().unwrap();
        let b_health = engine.health(b_connection).await.unwrap();
        assert!(b_health.runtime.is_active(), "B's connection keeps running");
        assert!(!b_health.paused, "B's connection was never paused");
        // A's durable pause remains set for every member: the obsolete request
        // admitted and committed nothing.
        for connection in &fixture.connections {
            assert_eq!(
                fixture
                    .account
                    .settings(format!("connection/{connection}/paused"))
                    .await
                    .unwrap()
                    .unwrap()
                    .value_json,
                serde_json::Value::Bool(true),
                "the obsolete account's durable pause remains set"
            );
        }
        // Do not leave this extra engine handle (and the B runtime and account
        // queue it keeps registered) alive while the fixture closes the state
        // worker and removes its temporary tree.
        drop(b_health);
        drop(engine);
        fixture.close().await;
    }

    /// Engine account ownership is held through a target resume's final
    /// admission and its durable resume commit. The request is held at its
    /// validated-admission boundary and account B borrows the engine in
    /// exactly that window: B must not drain A's runtimes mid-request, so the
    /// request — obsolete once the switch is observed — reinstalls nothing,
    /// B's takeover removes every A runtime, and no A runtime survives in B's
    /// engine.
    #[tokio::test]
    async fn engine_ownership_is_held_through_target_resume_admission_and_commit() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, Some(*fixture.connections[0].as_uuid()), true)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let target = *fixture.connections[0].as_uuid();
        let resume = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&profile_a, Some(target), false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the resume reaches its validated-admission boundary")
            .unwrap();

        // The account switch mid-request, then B's admission.
        let second = fixture.install_second_account().await;
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        let engine = fixture.provider.engine.clone().unwrap();
        let admit_provider = fixture.provider.clone();
        let admit_key = second.key;
        let mut admission = tokio::spawn(async move {
            admit_provider
                .ensure_engine_account(&engine, admit_key)
                .await
                .map(|_ownership| ())
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut admission)
                .await
                .is_err(),
            "B must not borrow the engine while A's request is mid-flight",
        );

        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the held resume finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), admission)
            .await
            .expect("the takeover finishes")
            .unwrap()
            .unwrap();

        // B is admitted and its connection starts running.
        fixture
            .attach_connection(
                fixture
                    .provider
                    .state
                    .open_account(second.key)
                    .await
                    .unwrap(),
                second.connection,
                second.workspace,
                second.root_item,
                second.root.clone(),
                "account-b".to_owned(),
                false,
                true,
            )
            .await;
        for connection in &fixture.connections {
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_err(),
                "no A runtime survives in B's engine",
            );
        }
        let b_health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(second.connection)
            .await
            .unwrap();
        assert!(
            b_health.runtime.is_active(),
            "B's connection is admitted and running"
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the resume commit never runs under a newer account's session",
        );
        drop(b_health);
        fixture.close().await;
    }

    /// The same engine-account ownership spans a whole-account restore's
    /// final admission: held at its validated-admission boundary while B
    /// borrows the engine, no A runtime may survive B's takeover.
    #[tokio::test]
    async fn engine_ownership_is_held_through_whole_account_restore_admission() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let restore = tokio::spawn(async move { provider.restore_connections().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the account restore reaches its validated-admission boundary")
            .unwrap();

        // The account switch mid-request, then B's admission.
        let second = fixture.install_second_account().await;
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        let engine = fixture.provider.engine.clone().unwrap();
        let admit_provider = fixture.provider.clone();
        let admit_key = second.key;
        let mut admission = tokio::spawn(async move {
            admit_provider
                .ensure_engine_account(&engine, admit_key)
                .await
                .map(|_ownership| ())
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut admission)
                .await
                .is_err(),
            "B must not borrow the engine while A's restore is mid-flight",
        );

        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), restore)
            .await
            .expect("the held restore finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
            "an account switch makes the whole restore obsolete before any repair effect",
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), admission)
            .await
            .expect("the takeover finishes")
            .unwrap()
            .unwrap();

        // B is admitted and its connection starts running.
        fixture
            .attach_connection(
                fixture
                    .provider
                    .state
                    .open_account(second.key)
                    .await
                    .unwrap(),
                second.connection,
                second.workspace,
                second.root_item,
                second.root.clone(),
                "account-b".to_owned(),
                false,
                true,
            )
            .await;
        for connection in &fixture.connections {
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_err(),
                "no A runtime survives in B's engine",
            );
        }
        let b_health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(second.connection)
            .await
            .unwrap();
        assert!(
            b_health.runtime.is_active(),
            "B's connection is admitted and running"
        );
        drop(b_health);
        fixture.close().await;
    }

    /// A switch after the member enumeration and before the first member
    /// effect makes the whole request obsolete: a bulk resume admitted for the
    /// old account touches no member at all — no reconnect, no runtime resume,
    /// and no durable pause intent is cleared.
    #[tokio::test]
    async fn switch_after_enumeration_rejects_bulk_resume_before_any_member_effect() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, None, true)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume_profile = profile_a.clone();
        let resume = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&resume_profile, None, false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the bulk resume reaches the after-enumeration boundary")
            .unwrap();

        // The switch in the window after enumeration: no member effect has
        // happened yet.
        let mut b_profile = profile_a.clone();
        b_profile.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "storage-account-b",
        );
        b_profile.subject = "storage-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the rejected bulk resume finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        for connection in &fixture.connections {
            assert_eq!(
                fixture
                    .account
                    .settings(format!("connection/{connection}/paused"))
                    .await
                    .unwrap()
                    .unwrap()
                    .value_json,
                serde_json::Value::Bool(true),
                "no member's durable pause intent was cleared",
            );
            let health = fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(*connection)
                .await
                .unwrap();
            assert!(health.paused, "no member runtime was resumed");
            drop(health);
        }
        fixture.close().await;
    }

    /// The same after-enumeration window guards a bulk pause: an obsolete
    /// request never pauses a single member.
    #[tokio::test]
    async fn switch_after_enumeration_rejects_bulk_pause_before_any_member_effect() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let pause_profile = profile_a.clone();
        let pause = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&pause_profile, None, true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the bulk pause reaches the after-enumeration boundary")
            .unwrap();

        let mut b_profile = profile_a.clone();
        b_profile.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "storage-account-b",
        );
        b_profile.subject = "storage-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the rejected bulk pause finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        for connection in &fixture.connections {
            assert!(
                fixture
                    .account
                    .settings(format!("connection/{connection}/paused"))
                    .await
                    .unwrap()
                    .is_none(),
                "no member effect happened, including pause",
            );
            let health = fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(*connection)
                .await
                .unwrap();
            assert!(!health.paused, "no member runtime was paused");
            drop(health);
        }
        fixture.close().await;
    }

    /// A switch between bulk members keeps the already effected member and
    /// rejects the next one: member 0's pause stands, and member 1 is touched
    /// by neither a durable intent nor its runtime.
    #[tokio::test]
    async fn switch_between_bulk_members_rejects_the_next_pause_member() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let pause_profile = profile_a.clone();
        let pause = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&pause_profile, None, true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the bulk pause reaches the between-members boundary")
            .unwrap();

        // The switch exactly between members: member 0 is fully paused.
        let mut b_profile = profile_a.clone();
        b_profile.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "storage-account-b",
        );
        b_profile.subject = "storage-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the rejected bulk pause finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the first member's pause stands",
        );
        let first = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(first.paused, "the first member's runtime is paused");
        drop(first);
        assert!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[1]))
                .await
                .unwrap()
                .is_none(),
            "the next member received no durable pause intent",
        );
        let second = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[1])
            .await
            .unwrap();
        assert!(!second.paused, "the next member's runtime was never paused");
        drop(second);
        fixture.close().await;
    }

    /// A→B after the durable pause commit while Pause waits for the running
    /// map rejects at the post-wait admission fence. A's runtime stays running
    /// and the displaced request reports no success; the committed intent is
    /// allowed to stand.
    #[tokio::test]
    async fn switch_during_pause_map_wait_does_not_pause_or_report_success() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        let engine = fixture.provider.engine.clone().unwrap();
        let running = engine.running_map_guard_for_test().await;
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let pause_profile = profile_a.clone();
        let mut pause = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&pause_profile, Some(target), true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the pause commits its durable intent")
            .unwrap();
        release_tx.send(()).unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut pause)
                .await
                .is_err(),
            "the pause is waiting for the held running map"
        );

        let mut profile_b = profile_a.clone();
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "pause-map-account-b",
        );
        profile_b.subject = "pause-map-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));
        drop(running);
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the released pause finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the durable pause committed before the map wait remains",
        );
        let health = engine.health(fixture.connections[0]).await.unwrap();
        assert!(
            !health.paused,
            "the displaced pause never touches A's runtime"
        );
        drop(health);
        drop(engine);
        fixture.close().await;
    }

    /// A switch after a member's durable pause write — before its runtime
    /// pause effect — makes the request obsolete. The committed pause intent
    /// may stand, but the obsolete request touches no runtime and reports no
    /// success.
    #[tokio::test]
    async fn switch_after_the_pause_write_rejects_the_member_before_its_runtime_pause() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let pause_profile = profile_a.clone();
        let pause = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&pause_profile, Some(target), true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the pause reaches its after-write boundary")
            .unwrap();

        // The switch exactly between the settings write and the runtime pause
        // effect: the durable pause intent is already committed.
        let mut b_profile = profile_a.clone();
        b_profile.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "storage-account-b",
        );
        b_profile.subject = "storage-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the rejected pause finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the committed pause intent may stand",
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            !health.paused,
            "the obsolete request never touched the runtime"
        );
        assert!(
            health.runtime.is_active(),
            "the untouched runtime is still the live one"
        );
        drop(health);
        fixture.close().await;
    }

    /// A switch at the admission boundary never reconnects an inactive target:
    /// the reconnected runtime would be installed in the newer account's
    /// engine. The stale entry stays exactly as it was and the member stays
    /// durably paused.
    #[tokio::test]
    async fn switch_at_the_admission_boundary_reconnects_no_inactive_target() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, false).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, Some(target), true)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume_profile = profile_a.clone();
        let resume = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&resume_profile, Some(target), false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the resume reaches its validated-admission boundary")
            .unwrap();

        let mut b_profile = profile_a.clone();
        b_profile.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "storage-account-b",
        );
        b_profile.subject = "storage-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the held resume finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            !health.runtime.is_active(),
            "the obsolete request reconnected no inactive target"
        );
        drop(health);
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the member's durable pause intent remains set",
        );
        fixture.close().await;
    }

    /// Real sign-out against a resume held at its admission boundary takes the
    /// same engine admission lease before draining and holds it until the old
    /// account can no longer be admitted. The held resume finishes first, and
    /// afterwards no old-account runtime survives sign-out — not even the one
    /// the held resume had just resumed.
    #[tokio::test]
    async fn sign_out_drains_after_the_admitted_resume_and_keeps_no_old_account_runtime() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        fixture
            .provider
            .set_connections_paused_for(&profile, Some(target), true)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume_profile = profile.clone();
        let resume = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&resume_profile, Some(target), false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the resume reaches its validated-admission boundary")
            .unwrap();

        // Real sign-out while the resume holds the admission lease: it must
        // wait for the lease before draining anything.
        let provider = fixture.provider.clone();
        let mut sign_out = tokio::spawn(async move { provider.sign_out().await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut sign_out)
                .await
                .is_err(),
            "sign-out waits for the engine admission lease the resume holds",
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            health.runtime.is_active(),
            "sign-out drains only after acquiring the admission lease"
        );
        assert!(
            health.paused,
            "the held resume has not resumed anything yet"
        );
        drop(health);

        release_tx.send(()).unwrap();
        let resumed = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the held resume finishes")
            .unwrap()
            .unwrap();
        assert_eq!(
            resumed,
            vec![target],
            "the request holding the lease finishes first"
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), sign_out)
            .await
            .expect("sign-out finishes once the lease is released")
            .unwrap()
            .unwrap();
        assert!(result.signed_out);
        for connection in &fixture.connections {
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_err(),
                "no old-account runtime survives sign-out",
            );
        }
        assert_eq!(*fixture.provider.engine_account.lock().await, None);
        assert!(
            fixture.provider.active_profile().is_none(),
            "the old account can no longer be admitted"
        );
        fixture.close().await;
    }

    /// A resume whose durable commit fails is not a resume: the final
    /// settings-write failure restores the paused state, so the durable pause
    /// intent and the live health both remain paused.
    #[tokio::test]
    async fn failed_resume_commit_keeps_durable_intent_and_live_health_paused() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        fixture
            .provider
            .set_connections_paused_for(&profile, Some(target), true)
            .await
            .unwrap();
        // The injected settings failure: the resume commit is the only update
        // of this pause intent, and it is aborted at the storage layer.
        let key = fixture.account.account_key();
        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(key).database()).unwrap();
        raw.execute(
            &format!(
                "CREATE TRIGGER fail_resume_commit BEFORE UPDATE ON settings \
                 WHEN NEW.scope_id = 'connection/{}/paused' \
                 BEGIN SELECT RAISE(ABORT, 'injected settings failure'); END",
                fixture.connections[0],
            ),
            rusqlite::params![],
        )
        .unwrap();
        drop(raw);

        let failure = fixture
            .provider
            .set_connections_paused_for(&profile, Some(target), false)
            .await
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Internal);
        assert_eq!(
            failure.message,
            "Durable state could not complete this operation; existing data was preserved",
        );
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the durable pause intent remains set",
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(health.paused, "live health remains paused");
        assert!(
            health.runtime.is_active(),
            "the paused runtime is still the live one"
        );
        drop(health);
        fixture.close().await;
    }

    /// The settings-failure rollback repeated with an initially running
    /// member: only an actual paused→running transition is ever rolled back,
    /// so a failed redundant resume must not newly pause an already-running
    /// member. It remains running and the failed commit records no durable
    /// pause intent.
    #[tokio::test]
    async fn failed_resume_commit_keeps_an_already_running_member_running() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        // The injected settings failure: this member was never paused, so the
        // resume commit is the only write of this pause intent, and it is
        // aborted at the storage layer.
        let key = fixture.account.account_key();
        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(key).database()).unwrap();
        // SQLite allows only one event per trigger, so the BEFORE INSERT OR
        // UPDATE guard is split into one trigger per event.
        for event in ["INSERT", "UPDATE"] {
            raw.execute(
                &format!(
                    "CREATE TRIGGER fail_resume_commit_{} BEFORE {} ON settings \
                     WHEN NEW.scope_id = 'connection/{}/paused' \
                     BEGIN SELECT RAISE(ABORT, 'injected settings failure'); END",
                    event.to_lowercase(),
                    event,
                    fixture.connections[0],
                ),
                rusqlite::params![],
            )
            .unwrap();
        }
        drop(raw);

        let failure = fixture
            .provider
            .set_connections_paused_for(&profile, Some(target), false)
            .await
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Internal);
        assert_eq!(
            failure.message,
            "Durable state could not complete this operation; existing data was preserved",
        );
        assert!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .is_none(),
            "the failed commit records no durable pause intent",
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            !health.paused,
            "a failed redundant resume never newly pauses an already-running member"
        );
        assert!(
            health.runtime.is_active(),
            "the member remains the live running one"
        );
        drop(health);
        fixture.close().await;
    }

    /// A real `DisconnectKeepRegistration` landing while a targeted Resume is
    /// parked at the **provider reservation** (the IPC boundary, before any
    /// handler wait): the Resume admitted the marker revision captured with
    /// its reservation, so the Disconnect's newer marker wins — the member is
    /// reported as disconnected and the marker is never cleared by the older
    /// request.
    #[tokio::test]
    async fn a_disconnect_during_the_reservation_window_is_never_cleared_by_an_older_resume() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = *fixture.connections[0].as_uuid();

        // The user's Disconnect is prepared first: its preview is required by
        // the Unlink request.
        let prepared = fixture
            .provider
            .dispatch(
                wire::Request::PrepareUnlink(wire::PrepareUnlinkRequest {
                    operation_id: uuid::Uuid::new_v4(),
                    connection_id: target,
                    mode: wire::UnlinkMode::DisconnectKeepRegistration,
                }),
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        let preview_id = match prepared.result.unwrap() {
            wire::ResponseResult::PrepareUnlink(preview) => preview.preview_id,
            other => panic!("expected an unlink preview, got {other:?}"),
        };

        // Scenario A: a Disconnect that completes **before** the Resume is
        // dispatched. The Resume's reservation capture sees the marker, and
        // the user's explicit Resume is exactly the reconnect that admits it:
        // the drive reconnects and the marker is cleared at the admitted
        // revision.
        let disconnected = fixture
            .provider
            .dispatch(
                wire::Request::Unlink(wire::UnlinkRequest {
                    operation_id: uuid::Uuid::new_v4(),
                    connection_id: target,
                    mode: wire::UnlinkMode::DisconnectKeepRegistration,
                    preview_id,
                    accept_online_only_data_loss: false,
                }),
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        assert!(
            disconnected.result.is_ok(),
            "the Disconnect completes: {disconnected:?}"
        );
        let marker_before = fixture
            .account
            .settings(format!(
                "connection/{}/disconnected",
                fixture.connections[0]
            ))
            .await
            .unwrap();
        assert_eq!(
            marker_before.as_ref().map(|row| row.value_json.clone()),
            Some(serde_json::Value::Bool(true)),
            "the Disconnect's marker is set before the Resume"
        );
        let early = fixture
            .provider
            .dispatch(
                wire::Request::Resume(wire::ResumeRequest {
                    operation_id: uuid::Uuid::new_v4(),
                    connection_id: Some(target),
                }),
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        assert!(
            early.result.is_ok(),
            "an explicit Resume of a disconnected drive is the reconnect that admits its marker: {early:?}"
        );
        let cleared = fixture
            .account
            .settings(format!(
                "connection/{}/disconnected",
                fixture.connections[0]
            ))
            .await
            .unwrap();
        assert_eq!(
            cleared.map(|row| row.value_json),
            Some(serde_json::Value::Bool(false)),
            "the explicit reconnect clears the marker it admitted"
        );

        // Scenario B: a Disconnect landing in the reservation window of an
        // older Resume. The marker revision captured at the reservation is
        // unchanged by the newer Disconnect, so the CAS refuses and the
        // marker survives exactly — same value **and** same revision.
        let second_preview = match fixture
            .provider
            .dispatch(
                wire::Request::PrepareUnlink(wire::PrepareUnlinkRequest {
                    operation_id: uuid::Uuid::new_v4(),
                    connection_id: target,
                    mode: wire::UnlinkMode::DisconnectKeepRegistration,
                }),
                tokio_util::sync::CancellationToken::new(),
            )
            .await
            .result
            .unwrap()
        {
            wire::ResponseResult::PrepareUnlink(preview) => preview.preview_id,
            other => panic!("expected an unlink preview, got {other:?}"),
        };
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume = tokio::spawn(async move {
            provider
                .dispatch(
                    wire::Request::Resume(wire::ResumeRequest {
                        operation_id: uuid::Uuid::new_v4(),
                        connection_id: Some(target),
                    }),
                    tokio_util::sync::CancellationToken::new(),
                )
                .await
        });
        reached_rx.await.unwrap();

        // The real DisconnectKeepRegistration completes inside the window.
        let disconnected = fixture
            .provider
            .dispatch(
                wire::Request::Unlink(wire::UnlinkRequest {
                    operation_id: uuid::Uuid::new_v4(),
                    connection_id: target,
                    mode: wire::UnlinkMode::DisconnectKeepRegistration,
                    preview_id: second_preview,
                    accept_online_only_data_loss: false,
                }),
                tokio_util::sync::CancellationToken::new(),
            )
            .await;
        assert!(
            disconnected.result.is_ok(),
            "the Disconnect completes in the window: {disconnected:?}"
        );
        // The Disconnect's marker is the exact state the older Resume must
        // leave untouched: same value **and** same revision.
        let marker_race_baseline = fixture
            .account
            .settings(format!(
                "connection/{}/disconnected",
                fixture.connections[0]
            ))
            .await
            .unwrap();
        drop(release_tx);
        let resumed = resume.await.unwrap();

        // The older Resume observed the newer marker at its installation and
        // refused instead of clearing it: its target is reported disconnected,
        // and the marker survives exactly as the Disconnect left it.
        let resumed_error = resumed.result.unwrap_err();
        assert_eq!(
            resumed_error.code,
            wire::ProtocolErrorCode::Conflict,
            "the exact Disconnect disposition for the older Resume: {resumed_error:?}"
        );
        let marker_after = fixture
            .account
            .settings(format!(
                "connection/{}/disconnected",
                fixture.connections[0]
            ))
            .await
            .unwrap();
        assert_eq!(
            marker_after.map(|row| (row.value_json, row.revision)),
            marker_race_baseline.map(|row| (row.value_json, row.revision)),
            "the Disconnect's marker value and revision are both unchanged by the older Resume"
        );
        fixture.close().await;
    }

    /// An account admission that goes stale while the registration waits is
    /// refused inside the Windows registration fence: no native registration
    /// is created, no settings row is written, and the caller sees the
    /// account-change refusal instead of a silent install.
    #[tokio::test]
    async fn a_stale_admission_refuses_the_registration_before_any_effect() {
        use hfdrive_windows::filesystem::validate::{RootContext, validate_sync_root};
        let fixture = Fixture::open().await;
        let user_sid = fixture.provider.user_sid.clone();
        let connection = hfdrive_core::ids::ConnectionId::new();
        let mut directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("guarded-root");
        std::fs::create_dir(&root).unwrap();
        // Automatic deletion is disabled before the registration-capable
        // call: if this refusal ever regressed and an assertion unwound, the
        // tree would otherwise be deleted under a live registration.
        directory.disable_cleanup(true);
        let validated = validate_sync_root(
            &root,
            &RootContext {
                state_dir: directory.path().join("state"),
                configured_roots: Vec::new(),
                existing_sync_root_id: None,
            },
        )
        .unwrap();
        let refused = crate::sync::registry::register_connection(
            &fixture.account,
            connection,
            &validated,
            &user_sid,
            "HF Drive guard regression",
            env!("CARGO_PKG_VERSION"),
            crate::sync::registry::AdmissionGuard::new(|| false),
        )
        .await;
        // Capture every observation as a Result — no unwrap — then settle the
        // fenced retirement (deleting only on a proven one, otherwise
        // retaining and naming the tree) **before** any assertion, so a failed
        // assertion can never leave an unnamed tree behind even when the
        // retirement succeeded.
        let settings = crate::sync::registry::load_registration(&fixture.account, connection).await;
        let native = crate::sync::registry::registration_present(&user_sid, connection);
        let path_native =
            hfdrive_windows::cfapi::sync_root_registered_at_path(&validated.final_path);
        let retirement = hfdrive_windows::cfapi::unregister_sync_root(
            &user_sid,
            connection,
            &validated.final_path,
        );
        match retirement {
            Ok(true) => {
                // The retirement is proven — the tree may go.
                directory.disable_cleanup(false);
                directory.close().unwrap();
            }
            other => {
                let retained = directory.keep();
                eprintln!(
                    "the fenced retirement is unproven ({other:?}); the tree is retained at {}",
                    retained.display()
                );
            }
        }
        // Every observation is settled; the assertions can fail safely now.
        assert!(
            matches!(
                refused,
                Err(crate::sync::registry::AdmissionError::AccountChanged)
            ),
            "the refused registration outcome is preserved: {refused:?}"
        );
        assert!(
            matches!(settings, Ok(None)),
            "a refused registration writes no settings row: {settings:?}"
        );
        assert!(
            matches!(native, Ok(false)),
            "a refused registration creates no registration by id: {native:?}"
        );
        assert!(
            matches!(path_native, Ok(false)),
            "a refused registration creates no registration at the known path: {path_native:?}"
        );
        fixture.close().await;
    }

    /// A fresh Connect operation against an already-registered root: the root
    /// already carries this connection's own Windows registration, so the
    /// connect admission must go through the persisted-registration restore —
    /// which proves the registration ownership and the recorded volume and
    /// adopts the registration — instead of admission without an expected
    /// registration ID, which refuses the root's own registration as unowned.
    /// A persisted registration identity that is not the connection's own is
    /// foreign and stays refused.
    #[tokio::test]
    async fn fresh_connect_operation_against_an_already_registered_root_restores_its_registration()
    {
        use hfdrive_windows::filesystem::validate::{RootContext, validate_sync_root};
        let fixture = Fixture::open().await;
        let connection = fixture.connections[0];
        let user_sid = fixture.provider.user_sid.clone();
        // Install cleanup before any registration or assertion: if this test
        // unwinds, the real root is unregistered before `fixture` drops its
        // temporary directory (the same ordering as repair's SyncRootGuard).
        let mut sync_root =
            SyncRootGuard::new(&user_sid, connection, fixture.roots[0].clone(), None);
        let account_key = fixture.account.account_key();
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == connection)
            .unwrap();
        let root = fixture.roots[0].clone();

        // A persisted registration identity that belongs to another
        // connection is foreign: it is never adopted and never overwritten.
        crate::sync::registry::persist_registration(
            &fixture.account,
            connection,
            &crate::sync::registry::RegistrationRecord {
                sync_root_id: format!("HFDrive!{user_sid}!foreign-connection"),
                volume_guid: String::new(),
                volume_serial: 0,
                registered: false,
            },
            || true,
        )
        .await
        .unwrap();
        let refusal = fixture
            .provider
            .admit_connect_target(account_key, connection, &root, &record.binding)
            .await
            .unwrap_err();
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            refusal.message,
            "The connection root or registration conflicts with its persisted identity",
            "a foreign registration identity is refused, never adopted"
        );

        // The root is really registered under this connection's identity; the
        // durable registration record follows from the registration itself.
        let validated = validate_sync_root(
            &root,
            &RootContext {
                state_dir: fixture.provider.paths.base().to_path_buf(),
                configured_roots: Vec::new(),
                existing_sync_root_id: None,
            },
        )
        .unwrap();
        crate::sync::registry::register_connection(
            &fixture.account,
            connection,
            &validated,
            &user_sid,
            "HF Drive connect regression",
            env!("CARGO_PKG_VERSION"),
            crate::sync::registry::AdmissionGuard::always(),
        )
        .await
        .unwrap();

        // Admission without an expected registration ID refuses the root's
        // own registration as unowned — the exact behavior the connect
        // admission must not reproduce.
        let unowned = crate::sync::registry::admit_root(
            connection,
            &root,
            &record.binding,
            fixture.provider.paths.base(),
            &[],
            &user_sid,
        )
        .unwrap_err();
        assert!(
            matches!(unowned, crate::sync::registry::AdmissionError::LocalRoot(_)),
            "admission without the expected registration ID refuses an already-registered root"
        );

        // The connect admission restores the persisted registration and
        // admits the very same root.
        let admitted = fixture
            .provider
            .admit_connect_target(account_key, connection, &root, &record.binding)
            .await
            .expect("a fresh Connect operation adopts its own already-registered root");
        assert_eq!(admitted.path, root);

        sync_root.unregister().unwrap();
        fixture.close().await;
        sync_root.close().unwrap();
    }

    /// An actual connected re-review must adopt the connection's own registered
    /// root. Plain engine admission has no expected registration ID and fails
    /// before the read-only Hub request; this full preview now succeeds.
    #[tokio::test]
    async fn preview_connect_against_connected_registered_root_succeeds() {
        use hfdrive_windows::filesystem::validate::{RootContext, validate_sync_root};

        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let connection = fixture.connections[0];
        let user_sid = fixture.provider.user_sid.clone();
        let mut sync_root =
            SyncRootGuard::new(&user_sid, connection, fixture.roots[0].clone(), None);
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == connection)
            .unwrap();
        let root = fixture.roots[0].clone();
        let validated = validate_sync_root(
            &root,
            &RootContext {
                state_dir: fixture.provider.paths.base().to_path_buf(),
                configured_roots: Vec::new(),
                existing_sync_root_id: None,
            },
        )
        .unwrap();
        crate::sync::registry::register_connection(
            &fixture.account,
            connection,
            &validated,
            &user_sid,
            "HF Drive preview regression",
            env!("CARGO_PKG_VERSION"),
            crate::sync::registry::AdmissionGuard::always(),
        )
        .await
        .unwrap();

        // Fixture::open replaces the provider's token source, so restore the
        // account-runtime admission that a connected session would hold. The
        // native preview cannot capture a dispatch lease without this epoch.
        let account_key = fixture.account.account_key();
        let epoch = fixture
            .provider
            .auth
            .authorization_epoch(account_key)
            .unwrap();
        fixture.provider.tokens.admit(account_key, epoch).unwrap();

        let server = preview_server(&record.binding).await;
        let _endpoint = use_preview_endpoint(server.endpoint.clone());
        let preview = fixture
            .provider
            .preview_connect(wire::PreviewConnectRequest {
                operation_id: *OperationId::new().as_uuid(),
                connection_id: *connection.as_uuid(),
                root_path: root.to_str().unwrap().to_owned(),
                mode: wire::ConnectionMode::Writable,
            })
            .await
            .expect("the connected root passes ownership-aware preview admission");
        assert_eq!(preview.connection_id, *connection.as_uuid());
        assert!(
            preview.enable,
            "the read-only empty-bucket review completed"
        );

        // A standalone re-review has no final Connect consent step. Its Public
        // observation must therefore quiesce and install the durable release
        // block on its own, without rewriting the user's unpaused preference.
        fixture
            .account
            .set_settings(
                format!("connection/{connection}/paused"),
                serde_json::Value::Bool(false),
                None,
            )
            .await
            .unwrap();
        drop(_endpoint);
        drop(server);
        let server = preview_server_with_policy(&record.binding, true, false).await;
        let _endpoint = use_preview_endpoint(server.endpoint.clone());
        fixture
            .provider
            .preview_connect(wire::PreviewConnectRequest {
                operation_id: *OperationId::new().as_uuid(),
                connection_id: *connection.as_uuid(),
                root_path: root.to_str().unwrap().to_owned(),
                mode: wire::ConnectionMode::Writable,
            })
            .await
            .expect("the standalone Public preview itself completes");
        let engine = fixture.provider.engine.clone().unwrap();
        assert!(engine.health(connection).await.unwrap().paused);
        assert!(public_consent_outstanding(
            &fixture
                .account
                .get_connection(connection)
                .await
                .unwrap()
                .unwrap()
        ));
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{connection}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false)
        );
        let profile = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .resume_reserved_connection(
                &engine,
                profile.account_key,
                connection,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect_err("Resume cannot cross the standalone Public observation");
        drop(engine);

        sync_root.unregister().unwrap();
        fixture.close().await;
        sync_root.close().unwrap();
    }

    #[tokio::test]
    async fn failed_connect_inventory_retains_public_quiesce_and_release_block() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let profile = fixture.provider.current_account().unwrap();
        let epoch = fixture
            .provider
            .auth
            .authorization_epoch(profile.account_key)
            .unwrap();
        fixture
            .provider
            .tokens
            .admit(profile.account_key, epoch)
            .unwrap();
        fixture
            .account
            .set_settings(
                format!("connection/{target}/paused"),
                serde_json::Value::Bool(false),
                None,
            )
            .await
            .unwrap();
        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        let server = preview_server_with_policy(&setup.binding, true, true).await;
        let _endpoint = use_preview_endpoint(server.endpoint.clone());
        let revision = setup
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get("visibility_revision"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);

        let _failure = fixture
            .provider
            .read_live_namespace(
                &profile,
                &setup,
                true,
                revision,
                fixture.provider.activation_revision(),
            )
            .await
            .err()
            .expect("the injected inventory failure follows the Public observation");
        let engine = fixture.provider.engine.clone().unwrap();
        assert!(engine.health(target).await.unwrap().paused);
        assert!(public_consent_outstanding(
            &fixture
                .account
                .get_connection(target)
                .await
                .unwrap()
                .unwrap()
        ));
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false)
        );
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn denied_repair_candidate_retains_public_quiesce_and_release_block() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let profile = fixture.provider.current_account().unwrap();
        let epoch = fixture
            .provider
            .auth
            .authorization_epoch(profile.account_key)
            .unwrap();
        fixture
            .provider
            .tokens
            .admit(profile.account_key, epoch)
            .unwrap();
        fixture
            .account
            .set_settings(
                format!("connection/{target}/paused"),
                serde_json::Value::Bool(false),
                None,
            )
            .await
            .unwrap();
        let record = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        let server = preview_server_with_policy(&record.binding, true, false).await;
        let _endpoint = use_preview_endpoint(server.endpoint.clone());
        let identity = hfdrive_publication::AccountIdentity {
            issuer: &profile.issuer,
            subject: &profile.subject,
        };
        let publication =
            hfdrive_publication::PublicationBinding::new(&record.binding, &identity).unwrap();
        let candidate = hfdrive_publication::SupplementalCredentialRecord::new(
            publication.protection_context(*target.as_uuid()),
            "AKIADENIEDCANDIDATE".to_owned(),
            "denied-candidate-secret-1234567890".to_owned(),
        )
        .unwrap();
        let probe = ProbeRequest {
            run_id: hfdrive_core::ids::GenerationId::new(),
            connection_id: target,
            setup_id: Some(setup.setup_id),
            mode: ProbeMode::Full,
            staging_dir: fixture.cleanup.path().join("repair-probe"),
        };
        let revision = record.config_json["visibility_revision"]
            .as_u64()
            .into_iter()
            .chain(
                setup
                    .preview_json
                    .as_ref()
                    .and_then(|preview| preview.get("visibility_revision"))
                    .and_then(serde_json::Value::as_u64),
            )
            .max()
            .unwrap_or(0);
        let always = crate::sync::registry::AdmissionGuard::always();
        let verification = crate::repair::RepairVerifier::verify(
            fixture.provider.as_ref(),
            &always,
            &candidate,
            &profile,
            &record,
            crate::repair::RepairVerification {
                root_item_id: fixture.root_items[0],
                visibility_revision: revision,
                probe: &probe,
            },
        );
        let failure = crate::repair::deny_candidate_after_visibility(verification)
            .await
            .err()
            .expect("the deterministic candidate denial follows bucket verification");
        assert_eq!(failure.code, wire::ProtocolErrorCode::PermissionDenied);

        let engine = fixture.provider.engine.clone().unwrap();
        assert!(engine.health(target).await.unwrap().paused);
        assert!(public_consent_outstanding(
            &fixture
                .account
                .get_connection(target)
                .await
                .unwrap()
                .unwrap()
        ));
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false)
        );
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn confirmed_attaches_reach_namespace_validation_without_a_local_baseline() {
        let fixture = Fixture::open().await;
        let profile = fixture.provider.current_account().unwrap();
        let account_key = fixture.account.account_key();
        let epoch = fixture
            .provider
            .auth
            .authorization_epoch(account_key)
            .unwrap();
        fixture.provider.tokens.admit(account_key, epoch).unwrap();
        let template = fixture
            .account
            .get_connection(fixture.connections[0])
            .await
            .unwrap()
            .unwrap()
            .binding;
        let empty_fingerprint = crate::setup_namespace::ordinary_fingerprint(&[]).to_string();

        for mode in [ConnectionMode::Writable, ConnectionMode::ReadOnly] {
            let enable = mode == ConnectionMode::Writable;
            let mut binding = template.clone();
            binding.workspace_id = WorkspaceId::new();
            binding.bucket.bucket_id = BucketId::new(format!("confirmed-attach-{enable}")).unwrap();
            binding.bucket.bucket_name =
                BucketName::new(format!("confirmed-attach-{enable}")).unwrap();
            let setup = fixture
                .provider
                .state
                .reserve_setup(SetupDraft {
                    operation_id: OperationId::new(),
                    account_key,
                    binding: binding.clone(),
                    initialize: mode == ConnectionMode::Writable,
                })
                .await
                .unwrap();
            let preview_id = hfdrive_core::ids::SetupId::new();
            let bootstrap = crate::setup_namespace::BootstrapIds {
                operation_id: *OperationId::new().as_uuid(),
                commit_id: *hfdrive_core::ids::CommitId::new().as_uuid(),
                generation_id: *hfdrive_core::ids::GenerationId::new().as_uuid(),
                probe_run_id: *hfdrive_core::ids::GenerationId::new().as_uuid(),
                author_device_id: Some(*fixture.provider.device_id.as_uuid()),
                created_at: "2026-12-03T00:00:00Z".to_owned(),
            };
            let root = fixture
                .cleanup
                .path()
                .join(format!("confirmed-attach-{enable}-root"));
            std::fs::create_dir(&root).unwrap();
            fixture
                .provider
                .state
                .attach_setup_preview(
                    setup.setup_id,
                    serde_json::json!({
                        "preview_id": preview_id.to_string(),
                        "evidence_generation": 0,
                        "mode": if enable { "writable" } else { "read_only" },
                        "visibility": "private",
                        "visibility_revision": 0,
                        "enable": enable,
                        "established": !enable,
                        "requires_review": false,
                        "binding_observed": true,
                        "binding_confirmed": true,
                        "root_item_id": fixture.root_items[0].to_string(),
                        "bootstrap": serde_json::to_value(&bootstrap).unwrap(),
                        "probe_run_id": bootstrap.probe_run_id.to_string(),
                        "head_generation": (!enable).then(|| bootstrap.generation_id.to_string()),
                        "head_commit_id": (!enable).then(|| bootstrap.commit_id.to_string()),
                        "ordinary_inventory_fingerprint": empty_fingerprint,
                    }),
                    root.clone(),
                    mode,
                )
                .await
                .unwrap();
            let server = preview_server(&binding).await;
            let _endpoint = use_preview_endpoint(server.endpoint.clone());
            let request = wire::ConnectRequest {
                operation_id: *OperationId::new().as_uuid(),
                preview_id: *preview_id.as_uuid(),
                accept_public_history: false,
                accept_review: false,
            };
            let evidence = crate::storage::ReservationEvidence::capture(
                &fixture.provider,
                &wire::Request::Connect(request.clone()),
                Some(&profile),
            )
            .await
            .unwrap();
            let failure = fixture
                .provider
                .connect(&profile, request, evidence)
                .await
                .expect_err("the confirmed binding is absent from the observed namespace");
            assert_ne!(
                failure.code,
                wire::ProtocolErrorCode::NotFound,
                "Connect must not look up a missing pre-registration baseline in {mode:?}"
            );
            assert_eq!(
                failure.code,
                if enable {
                    wire::ProtocolErrorCode::PreviewChanged
                } else {
                    wire::ProtocolErrorCode::Conflict
                }
            );
            assert!(
                fixture
                    .account
                    .get_connection(setup.connection_id)
                    .await
                    .unwrap()
                    .is_none(),
                "the failed first attach remains unregistered"
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn confirmed_first_attach_rechecks_a_local_file_added_after_preview() {
        let fixture = Fixture::open().await;
        let profile = fixture.provider.current_account().unwrap();
        let account_key = fixture.account.account_key();
        let epoch = fixture
            .provider
            .auth
            .authorization_epoch(account_key)
            .unwrap();
        fixture.provider.tokens.admit(account_key, epoch).unwrap();
        let mut binding = fixture
            .account
            .get_connection(fixture.connections[0])
            .await
            .unwrap()
            .unwrap()
            .binding;
        binding.workspace_id = WorkspaceId::new();
        binding.bucket.bucket_id = BucketId::new("first-attach-local-recheck".to_owned()).unwrap();
        binding.bucket.bucket_name =
            BucketName::new("first-attach-local-recheck".to_owned()).unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key,
                binding: binding.clone(),
                initialize: true,
            })
            .await
            .unwrap();
        let root = fixture.cleanup.path().join("first-attach-local-recheck");
        std::fs::create_dir(&root).unwrap();
        let server = preview_server(&binding).await;
        let _endpoint = use_preview_endpoint(server.endpoint.clone());
        let reviewed = fixture
            .provider
            .preview_connect(wire::PreviewConnectRequest {
                operation_id: *OperationId::new().as_uuid(),
                connection_id: *setup.connection_id.as_uuid(),
                root_path: root.to_str().unwrap().to_owned(),
                mode: wire::ConnectionMode::Writable,
            })
            .await
            .unwrap();

        // Model an established bucket's binding confirmation without creating
        // this device's registration. That remote evidence must not suppress
        // the first attach's local-input recheck.
        let current = fixture
            .provider
            .state
            .get_setup(setup.setup_id)
            .await
            .unwrap()
            .unwrap();
        let mut accepted = current.preview_json.unwrap();
        accepted["binding_confirmed"] = serde_json::Value::Bool(true);
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                accepted,
                root.clone(),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        std::fs::write(root.join("added-after-preview.txt"), b"new local bytes").unwrap();

        let request = wire::ConnectRequest {
            operation_id: *OperationId::new().as_uuid(),
            preview_id: reviewed.preview_id,
            accept_public_history: false,
            accept_review: false,
        };
        let evidence = crate::storage::ReservationEvidence::capture(
            &fixture.provider,
            &wire::Request::Connect(request.clone()),
            Some(&profile),
        )
        .await
        .unwrap();
        let failure = fixture
            .provider
            .connect(&profile, request, evidence)
            .await
            .expect_err("the post-review local file requires a refreshed review");
        assert_eq!(failure.code, wire::ProtocolErrorCode::PreviewChanged);
        assert!(
            failure.message.contains("local_fingerprint"),
            "the refusal is the local recheck, not a later namespace error: {failure:?}"
        );
        assert!(
            fixture
                .account
                .get_connection(setup.connection_id)
                .await
                .unwrap()
                .is_none(),
            "the rejected first attach was never registered"
        );
        fixture.close().await;
    }

    /// An inactive target with no durable pause row is nevertheless installed
    /// paused. If A→B switches after registration but before the fenced
    /// release, the obsolete request is rejected and A never starts.
    #[tokio::test]
    async fn inactive_installation_never_starts_when_account_switches_before_release() {
        let fixture = Fixture::open().await;
        let target = fixture.connections[0];
        assert!(
            fixture
                .account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .is_none(),
            "this regression starts without any durable pause row"
        );
        let record = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        let entry = crate::sync::registry::restore_connections(
            &fixture.account,
            std::slice::from_ref(&record),
            fixture.provider.paths.base(),
            &fixture.provider.user_sid,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
        let profile_a = fixture.provider.current_account().unwrap();
        let engine = fixture.provider.engine.clone().unwrap();
        let user_sid = fixture.provider.user_sid.clone();
        let mut sync_root = SyncRootGuard::new(&user_sid, target, fixture.roots[0].clone(), None);
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .reservation_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let install_engine = engine.clone();
        let install_profile = profile_a.clone();
        let install = tokio::spawn(async move {
            let _lease = provider.engine_account.lock().await;
            let guard = provider.admission_guard(install_profile.account_key);
            provider
                .connect_restored_entry(
                    &install_engine,
                    &entry,
                    &install_profile,
                    RestoredConnectOptions {
                        replace: false,
                        release_after_connect: false,
                        marker_admission: None,
                    },
                    &guard,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), reached_rx)
            .await
            .expect("the inactive target reaches its post-installation boundary")
            .unwrap();

        let mut profile_b = profile_a.clone();
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "inactive-install-account-b",
        );
        profile_b.subject = "inactive-install-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));
        let health = engine.health(target).await.unwrap();
        assert!(health.runtime.is_active());
        assert!(
            health.paused,
            "registration and CFAPI installation never constitute the first resume"
        );
        drop(health);
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(10), install)
            .await
            .expect("the gated installation finishes")
            .unwrap()
            .unwrap_err();
        let failure = match failure {
            ConnectEntryFailure::Failed(error) => error,
            other => panic!("expected a protocol failure, got {other:?}"),
        };
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(
            engine.health(target).await.unwrap().paused,
            "A remains paused after its obsolete release is rejected"
        );
        drop(engine);
        fixture.close().await;
        sync_root.unregister().unwrap();
        sync_root.close().unwrap();
    }

    #[tokio::test]
    async fn writable_preview_before_read_only_finalization_installs_nothing() {
        let fixture = Fixture::open().await;
        let profile = fixture.provider.current_account().unwrap();
        let first = fixture
            .account
            .get_connection(fixture.connections[0])
            .await
            .unwrap()
            .unwrap();
        let mut binding = first.binding.clone();
        binding.workspace_id = WorkspaceId::new();
        binding.bucket.bucket_id = BucketId::new("connect-preview-race".to_owned()).unwrap();
        binding.bucket.bucket_name = BucketName::new("connect-preview-race".to_owned()).unwrap();
        let root = fixture.cleanup.path().join("connect-preview-race-root");
        std::fs::create_dir(&root).unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: profile.account_key,
                binding,
                initialize: false,
            })
            .await
            .unwrap();
        let accepted_id = hfdrive_core::ids::SetupId::new();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": accepted_id.to_string(),
                    "evidence_generation": 0,
                    "root_item_id": ItemId::new().to_string(),
                    "visibility": "private",
                }),
                root.clone(),
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        // The second review changes both preview identity and mode after the
        // first Connect's validation but before finalization.
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": hfdrive_core::ids::SetupId::new().to_string(),
                    "evidence_generation": 0,
                    "root_item_id": ItemId::new().to_string(),
                    "visibility": "private",
                }),
                root.clone(),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();

        let failure = fixture
            .provider
            .finalize_connect_registry(
                profile.account_key,
                crate::connect::ConnectRegistryFinalization {
                    setup_id: setup.setup_id,
                    replay: false,
                    preview_id: accepted_id,
                    root_path: root,
                    mode: ConnectionMode::ReadOnly,
                    evidence_generation: 0,
                    probed_credential: None,
                },
            )
            .await
            .expect_err("the replaced read-only review cannot finalize");
        assert_eq!(failure.code, wire::ProtocolErrorCode::PreviewChanged);
        assert!(
            fixture
                .account
                .get_connection(setup.connection_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(setup.connection_id)
                .await
                .is_err(),
            "no writable runtime is installed for the read-only request"
        );
        fixture.close().await;
    }

    /// A switch at the durable Connect finalization boundary rejects the old
    /// request before either registry side changes.
    #[tokio::test]
    async fn account_switch_before_connect_finalization_changes_no_durable_row() {
        let fixture = Fixture::open().await;
        let profile_a = fixture.provider.current_account().unwrap();
        let first = fixture
            .account
            .get_connection(fixture.connections[0])
            .await
            .unwrap()
            .unwrap();
        let mut binding = first.binding.clone();
        binding.workspace_id = WorkspaceId::new();
        binding.bucket.bucket_id = BucketId::new("connect-finalize-switch".to_owned()).unwrap();
        binding.bucket.bucket_name = BucketName::new("connect-finalize-switch".to_owned()).unwrap();
        let root = fixture.cleanup.path().join("connect-finalize-switch-root");
        std::fs::create_dir(&root).unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: profile_a.account_key,
                binding,
                initialize: false,
            })
            .await
            .unwrap();
        let preview_id = hfdrive_core::ids::SetupId::new();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": preview_id.to_string(),
                    "evidence_generation": 0,
                    "root_item_id": ItemId::new().to_string(),
                    "visibility": "private",
                }),
                root.clone(),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let finalize = tokio::spawn(async move {
            let _lease = provider.engine_account.lock().await;
            provider
                .finalize_connect_registry(
                    profile_a.account_key,
                    crate::connect::ConnectRegistryFinalization {
                        setup_id: setup.setup_id,
                        replay: false,
                        preview_id,
                        root_path: root,
                        mode: ConnectionMode::Writable,
                        evidence_generation: 0,
                        probed_credential: None,
                    },
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("Connect reaches its finalization boundary")
            .unwrap();
        let mut profile_b = fixture.provider.current_account().unwrap();
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "connect-finalize-account-b",
        );
        profile_b.subject = "connect-finalize-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), finalize)
            .await
            .expect("the gated finalization finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        let setup = fixture
            .provider
            .state
            .get_setup(setup.setup_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(setup.status, hfdrive_state::SetupStatus::Active);
        assert!(
            fixture
                .account
                .get_connection(setup.connection_id)
                .await
                .unwrap()
                .is_none(),
            "the rejected request created no account-side connection row"
        );
        fixture.close().await;
    }

    /// Crash residue with an account-side connection but an Active setup must
    /// not let a different candidate folder reuse the old root's native proof.
    #[tokio::test]
    async fn partial_setup_rejects_a_different_root_after_registry_interruption() {
        let fixture = Fixture::open().await;
        let connection = fixture.connections[0];
        let record = fixture
            .account
            .get_connection(connection)
            .await
            .unwrap()
            .unwrap();
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            "UPDATE setup_intents SET phase = 'preview_ready', status = 'active', control_committed = 0 WHERE connection_id = ?1",
            rusqlite::params![connection.as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);
        let different = fixture.cleanup.path().join("different-candidate-root");
        std::fs::create_dir(&different).unwrap();
        let refusal = fixture
            .provider
            .preview_connect(wire::PreviewConnectRequest {
                operation_id: *OperationId::new().as_uuid(),
                connection_id: *connection.as_uuid(),
                root_path: different.to_str().unwrap().to_owned(),
                mode: wire::ConnectionMode::Writable,
            })
            .await
            .expect_err("the persisted connection root is authoritative");
        assert_eq!(refusal.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            refusal.message,
            "A connected bootstrap review cannot change its registered root or access mode"
        );
        assert_eq!(
            fixture
                .account
                .get_connection(connection)
                .await
                .unwrap()
                .unwrap()
                .root_path,
            record.root_path
        );
        fixture.close().await;
    }

    /// The mutation dispatcher's reserved profile, not a fresh current-account
    /// capture, controls Connect and Repair. An interactive A→B switch makes
    /// both obsolete before either can inspect or install A's old runtime.
    #[tokio::test]
    async fn connect_and_repair_dispatch_keep_the_reserved_account_after_a_switch() {
        let fixture = Fixture::open().await;
        let profile_a = fixture.provider.current_account().unwrap();
        let mut profile_b = profile_a.clone();
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "reserved-connect-repair-account-b",
        );
        profile_b.subject = "reserved-connect-repair-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));

        let request = hfdrive_protocol::Request::Connect(wire::ConnectRequest {
            operation_id: *OperationId::new().as_uuid(),
            preview_id: uuid::Uuid::new_v4(),
            accept_public_history: false,
            accept_review: false,
        });
        let evidence = crate::storage::ReservationEvidence::capture(
            &fixture.provider,
            &request,
            Some(&profile_a),
        )
        .await
        .unwrap();
        let connect = fixture
            .provider
            .execute_mutation_action(request, Some(&profile_a), evidence)
            .await
            .reply
            .result
            .unwrap_err();
        assert_eq!(connect.code, wire::ProtocolErrorCode::Conflict);

        let request = hfdrive_protocol::Request::RepairStorage(wire::RepairStorageRequest {
            operation_id: *OperationId::new().as_uuid(),
            connection_id: *fixture.connections[0].as_uuid(),
            credentials_from_connection_id: *fixture.connections[1].as_uuid(),
            staging_operation_id: None,
        });
        let evidence = crate::storage::ReservationEvidence::capture(
            &fixture.provider,
            &request,
            Some(&profile_a),
        )
        .await
        .unwrap();
        let repair = fixture
            .provider
            .execute_mutation_action(request, Some(&profile_a), evidence)
            .await
            .reply
            .result
            .unwrap_err();
        assert_eq!(repair.code, wire::ProtocolErrorCode::Conflict);
        fixture.close().await;
    }

    /// The reserved account is rechecked unconditionally right after the
    /// engine admission lease is acquired: a login switch (without sign-out)
    /// while the restore awaited the lease makes the request obsolete before
    /// it restores or installs anything — even though the engine already
    /// points at the old account.
    #[tokio::test]
    async fn switch_while_the_engine_lease_is_held_refuses_the_restore() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        // An unrelated holder keeps the engine admission lease.
        let provider = fixture.provider.clone();
        let (held_tx, held_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let holder = tokio::spawn(async move {
            let _lease = provider.engine_account.lock().await;
            let _ = held_tx.send(());
            let _ = release_rx.await;
        });
        held_rx.await.unwrap();
        let restore_provider = fixture.provider.clone();
        let mut restore = tokio::spawn(async move { restore_provider.restore_connections().await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut restore)
                .await
                .is_err(),
            "the restore waits for the engine admission lease",
        );

        // The login switches without sign-out exactly while the restore
        // awaits the lease.
        let second = fixture.install_second_account().await;
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), restore)
            .await
            .expect("the held restore finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        holder.await.unwrap();
        for connection in &fixture.connections {
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_ok(),
                "the already-admitted members keep their runtimes; the request simply never ran",
            );
        }
        fixture.close().await;
    }

    /// Gate A's installation, switch the login without sign-out, and assert no
    /// A registration and no A runtime: the reserved account is rechecked
    /// immediately before each installation — including whole-account restore
    /// — so the obsolete account installs nothing at all.
    #[tokio::test]
    async fn switch_at_the_installation_gate_creates_no_registration_or_runtime() {
        let fixture = Fixture::open().await;
        let user_sid = fixture.provider.user_sid.clone();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let restore = tokio::spawn(async move { provider.restore_connections().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the restore reaches its validated-admission boundary")
            .unwrap();

        // The login switch (without sign-out) before any member installation.
        let second = fixture.install_second_account().await;
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), restore)
            .await
            .expect("the held restore finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );
        for connection in &fixture.connections {
            assert!(
                !crate::sync::registry::registration_present(&user_sid, *connection).unwrap(),
                "no A registration was created",
            );
            assert!(
                crate::sync::registry::load_registration(&fixture.account, *connection)
                    .await
                    .unwrap()
                    .is_none(),
                "no persisted A registration identity was created",
            );
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_err(),
                "no A runtime was installed",
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn private_to_public_connected_replay_updates_returned_and_later_status() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let profile = fixture.provider.current_account().unwrap();
        let before = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(before.config_json["visibility"], "private");

        let lease = fixture.provider.engine_account.lock().await;
        let connected = fixture
            .provider
            .release_installed_connection_with_visibility(
                profile.account_key,
                lease,
                target,
                None,
                Some(true),
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect("the consented public replay succeeds");
        assert_eq!(connected.status.bucket.visibility, wire::Visibility::Public);
        let subsequent = fixture.provider.connection_status(target).await.unwrap();
        assert_eq!(subsequent.bucket.visibility, wire::Visibility::Public);
        let persisted = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.config_json["visibility"], "public");
        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(setup.preview_json.unwrap()["visibility"], "public");
        fixture.close().await;
    }

    #[tokio::test]
    async fn stale_private_replay_after_public_review_never_releases_runtime() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        engine.pause(target).await.unwrap();
        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        // A newer connected preview records Public while the old Private
        // replay is still holding revision zero before its release.
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": hfdrive_core::ids::SetupId::new().to_string(),
                    "root_item_id": fixture.root_items[0].to_string(),
                    "evidence_generation": 0,
                    "visibility": "public",
                }),
                fixture.roots[0].clone(),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        let profile = fixture.provider.current_account().unwrap();
        let lease = fixture.provider.engine_account.lock().await;
        let failure = fixture
            .provider
            .release_installed_connection_with_visibility_cas(
                profile.account_key,
                lease,
                target,
                None,
                Some((false, 0, false)),
                &crate::sync::registry::AdmissionGuard::always(),
                false,
            )
            .await
            .expect_err("the newer Public review rejects the old Private replay");
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        let health = engine.health(target).await.unwrap();
        assert!(
            health.paused,
            "visibility admission runs before any runtime release"
        );
        drop(health);
        let persisted = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(persisted.config_json["visibility"], "public");
        assert_eq!(persisted.config_json["public_consent_required"], true);
        let profile = fixture.provider.current_account().unwrap();
        let resume = fixture
            .provider
            .resume_reserved_connection(
                &engine,
                profile.account_key,
                target,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect_err("the durable Public-consent block also rejects a later resume");
        assert_eq!(resume.code, wire::ProtocolErrorCode::Conflict);
        assert!(engine.health(target).await.unwrap().paused);
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn public_preview_after_visibility_cas_blocks_the_actual_unpause() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        engine.pause(target).await.unwrap();
        let profile = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let release = tokio::spawn(async move {
            let lease = provider.engine_account.lock().await;
            provider
                .release_installed_connection_with_visibility_cas(
                    profile.account_key,
                    lease,
                    target,
                    None,
                    Some((false, 0, false)),
                    &crate::sync::registry::AdmissionGuard::always(),
                    false,
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the release passes its CAS and reaches the post-pause-lookup gate")
            .unwrap();

        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": hfdrive_core::ids::SetupId::new().to_string(),
                    "root_item_id": fixture.root_items[0].to_string(),
                    "evidence_generation": 0,
                    "visibility": "public",
                    "visibility_revision": 1,
                }),
                fixture.roots[0].clone(),
                ConnectionMode::Writable,
            )
            .await
            .expect("the newer Public preview lands after the Private CAS");
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), release)
            .await
            .expect("the final visibility fence finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(engine.health(target).await.unwrap().paused);
        let record = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert!(public_consent_outstanding(&record));
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn public_observation_while_release_reply_is_held_blocks_unpause() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        engine.pause(target).await.unwrap();
        let profile = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *VISIBILITY_RELEASE_REPLY_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((target, reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume = tokio::spawn(async move {
            provider
                .resume_reserved_connection(
                    &provider.engine.clone().unwrap(),
                    profile.account_key,
                    target,
                    &crate::sync::registry::AdmissionGuard::always(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the release worker reply is held")
            .unwrap();

        let setup = fixture
            .provider
            .state
            .get_setup_by_connection(target)
            .await
            .unwrap()
            .unwrap();
        let mut preview = setup.preview_json.unwrap();
        preview["preview_id"] = serde_json::json!(hfdrive_core::ids::SetupId::new().to_string());
        preview["visibility"] = serde_json::json!("public");
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                preview,
                fixture.roots[0].clone(),
                ConnectionMode::Writable,
            )
            .await
            .expect("the newer Public observation commits while the old reply is held");
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the fenced release finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(engine.health(target).await.unwrap().paused);
        let record = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert!(public_consent_outstanding(&record));
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn account_switch_while_release_reply_is_held_blocks_unpause() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        engine.pause(target).await.unwrap();
        let profile = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *VISIBILITY_RELEASE_REPLY_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some((target, reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume_profile = profile.clone();
        let resume = tokio::spawn(async move {
            provider
                .resume_reserved_connection(
                    &provider.engine.clone().unwrap(),
                    resume_profile.account_key,
                    target,
                    &crate::sync::registry::AdmissionGuard::always(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the release worker reply is held")
            .unwrap();
        let mut profile_b = profile;
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "held-release-account-b",
        );
        profile_b.subject = "held-release-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the fenced release finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(engine.health(target).await.unwrap().paused);
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn refused_public_replay_is_durable_and_quiesces_without_changing_pause_intent() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        fixture
            .account
            .set_settings(
                format!("connection/{target}/paused"),
                serde_json::Value::Bool(false),
                None,
            )
            .await
            .unwrap();
        let before = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        let revision = before.config_json["visibility_revision"]
            .as_u64()
            .unwrap_or(0);
        let profile = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .persist_refused_public_observation(
                profile.account_key,
                target,
                revision,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .unwrap();
        assert!(engine.health(target).await.unwrap().paused);
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false),
            "quiescing does not rewrite the user's pause preference"
        );
        let record = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.config_json["visibility"], "public");
        assert!(public_consent_outstanding(&record));
        let failure = fixture
            .provider
            .resume_reserved_connection(
                &engine,
                profile.account_key,
                target,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect_err("ordinary Resume sees the refused Public observation");
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(engine.health(target).await.unwrap().paused);
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn stale_public_refusal_does_not_pause_newer_accepted_release() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let engine = fixture.provider.engine.clone().unwrap();
        fixture
            .account
            .set_settings(
                format!("connection/{target}/paused"),
                serde_json::Value::Bool(false),
                None,
            )
            .await
            .unwrap();
        let before = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        let stale_revision = before.config_json["visibility_revision"]
            .as_u64()
            .unwrap_or(0);
        let profile = fixture.provider.current_account().unwrap();
        let lease = fixture.provider.engine_account.lock().await;
        fixture
            .provider
            .release_installed_connection_with_visibility(
                profile.account_key,
                lease,
                target,
                None,
                Some(true),
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect("the newer Public release is accepted and running");
        assert!(!engine.health(target).await.unwrap().paused);

        let installed = fixture
            .provider
            .persist_refused_public_observation(
                profile.account_key,
                target,
                stale_revision,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect("a stale refusal is harmless");
        assert_eq!(installed, None, "the old observation installs no revision");
        assert!(
            !engine.health(target).await.unwrap().paused,
            "the stale refusal cannot pause the newer accepted writer"
        );
        let current = fixture
            .account
            .get_connection(target)
            .await
            .unwrap()
            .unwrap();
        assert!(!public_consent_outstanding(&current));
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{target}/paused"))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(false)
        );
        drop(engine);
        fixture.close().await;
    }

    /// A Pause committed while the installation ran is honored when the
    /// installation is released: the release never unconditionally resumes
    /// over the latest durable pause, and an installation that left its
    /// runtime running is paused back to the committed intent. With no
    /// committed pause the release resumes the installed runtime.
    #[tokio::test]
    async fn the_release_honors_the_latest_durable_pause() {
        let mut fixture = Fixture::open().await;
        // Member 0 mirrors an installation that left its runtime running.
        fixture.attach(0, true).await;
        fixture
            .account
            .set_settings(
                format!("connection/{}/paused", fixture.connections[0]),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        let engine = fixture.provider.engine.clone().unwrap();
        let profile = fixture.provider.current_account().unwrap();
        let lease = fixture.provider.engine_account.lock().await;
        fixture
            .provider
            .release_installed_connection(
                profile.account_key,
                lease,
                fixture.connections[0],
                None,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect("the release completes");
        let health = engine.health(fixture.connections[0]).await.unwrap();
        assert!(
            health.paused,
            "the pause committed during installation is never undone by the release"
        );
        assert!(
            health.runtime.is_active(),
            "the installed runtime is the live one"
        );
        drop(health);

        // Member 1 mirrors an installation that started paused and has no
        // committed pause: the release resumes it.
        fixture
            .attach_connection(
                fixture.account.clone(),
                fixture.connections[1],
                fixture.workspaces[1],
                fixture.root_items[1],
                fixture.roots[1].clone(),
                "1".to_owned(),
                true,
                true,
            )
            .await;
        let lease = fixture.provider.engine_account.lock().await;
        fixture
            .provider
            .release_installed_connection(
                profile.account_key,
                lease,
                fixture.connections[1],
                None,
                &crate::sync::registry::AdmissionGuard::always(),
            )
            .await
            .expect("the release completes");
        let health = engine.health(fixture.connections[1]).await.unwrap();
        assert!(
            !health.paused,
            "an installation with no committed pause is released into running"
        );
        drop(health);
        drop(engine);
        fixture.close().await;
    }

    /// The release reads durable pause intent before its runtime effect. A
    /// login switch in that awaited window must reject the obsolete request
    /// instead of resuming account A's just-installed runtime under B.
    #[tokio::test]
    async fn account_switch_at_connect_release_gate_does_not_resume_old_runtime() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let target = fixture.connections[0];
        let profile_a = fixture.provider.current_account().unwrap();
        let engine = fixture.provider.engine.clone().unwrap();
        engine.pause(target).await.unwrap();
        assert!(engine.health(target).await.unwrap().paused);

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let release = tokio::spawn(async move {
            let lease = provider.engine_account.lock().await;
            provider
                .release_installed_connection(
                    profile_a.account_key,
                    lease,
                    target,
                    None,
                    &crate::sync::registry::AdmissionGuard::always(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("connect reaches its post-intent release gate")
            .unwrap();

        let mut profile_b = fixture.provider.current_account().unwrap();
        profile_b.account_key = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "connect-release-account-b",
        );
        profile_b.subject = "connect-release-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(profile_b));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), release)
            .await
            .expect("the gated connect release finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        let health = engine.health(target).await.unwrap();
        assert!(
            health.paused,
            "the obsolete release never resumed A's runtime"
        );
        drop(health);
        drop(engine);
        fixture.close().await;
    }

    /// The admission lease is released before the status measurement: an
    /// unrelated Pause runs to completion while the release is still inside
    /// `connection_status`'s residency walk instead of blocking behind the
    /// engine lease. The pause itself releases the parked scan, so a release
    /// that kept the lease would deadlock the test deterministically.
    #[tokio::test]
    async fn the_admission_lease_is_released_before_the_status_residency_walk() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let profile = fixture.provider.current_account().unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .status_scan_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        // The unrelated pause waits until the release is inside the residency
        // scan, runs to completion there, and only then releases the scan.
        let pause_provider = fixture.provider.clone();
        let pause_profile = profile.clone();
        let pause_target = *fixture.connections[1].as_uuid();
        let pause = tokio::spawn(async move {
            reached_rx.await.unwrap();
            let result = pause_provider
                .set_connections_paused_for(&pause_profile, Some(pause_target), true)
                .await;
            let _ = release_tx.send(());
            result
        });

        let engine = fixture.provider.engine.clone().unwrap();
        let lease = fixture.provider.engine_account.lock().await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fixture.provider.release_installed_connection(
                profile.account_key,
                lease,
                fixture.connections[0],
                None,
                &crate::sync::registry::AdmissionGuard::always(),
            ),
        )
        .await
        .expect("the release finishes once the unrelated pause completes");
        assert!(result.unwrap().status.connection_id == *fixture.connections[0].as_uuid());
        let paused = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the unrelated pause completes during the residency walk")
            .unwrap()
            .unwrap();
        assert_eq!(paused, vec![pause_target]);
        drop(engine);
        fixture.close().await;
    }

    #[tokio::test]
    async fn queued_pause_for_missing_runtime_is_rejected_after_account_switch() {
        let fixture = Fixture::open().await;
        let profile_a = fixture.provider.current_account().unwrap();
        let second = fixture.install_second_account().await;
        let target = *fixture.connections[0].as_uuid();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let pause = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&profile_a, Some(target), true)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("Pause reaches its post-write runtime boundary")
            .unwrap();
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), pause)
            .await
            .expect("the displaced Pause finishes")
            .unwrap()
            .expect_err("a missing runtime must not turn displaced admission into success");
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .is_some_and(|row| row.value_json.as_bool() == Some(true)),
            "the durable pause committed before the switch remains intact"
        );
        fixture.close().await;
    }

    /// A pause already queued behind the state worker's admission boundary is
    /// rejected when A→B activation displaces it. Neither A's durable state
    /// nor its runtime is mutated by the obsolete request.
    #[tokio::test]
    async fn activation_after_pause_enqueue_rejects_the_durable_write_and_runtime_pause() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let second = fixture.install_second_account().await;
        let target = *fixture.connections[0].as_uuid();
        let (gate, reached, release) = activation_commit_gate();
        let provider = fixture.provider.clone();
        let pause_profile = profile_a.clone();
        let pause = ACTIVATION_COMMIT_TEST_GATE.scope(gate.clone(), async move {
            provider
                .set_connections_paused_for(&pause_profile, Some(target), true)
                .await
        });
        let activate = async {
            tokio::time::timeout(std::time::Duration::from_secs(2), reached)
                .await
                .expect("the queued pause reaches its worker-side admission predicate")
                .unwrap();
            fixture
                .provider
                .switch_session_for_test(Some(second.profile.clone()));
            gate.admitted
                .store(false, std::sync::atomic::Ordering::Release);
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(pause, activate);
        let failure = result.unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .is_none(),
            "the displaced pause never changed durable intent"
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            !health.paused,
            "the rejected durable pause never touched A's runtime"
        );
        drop(health);
        fixture.close().await;
    }

    /// A→B activation after Resume's write was enqueued makes the worker
    /// reject the clear. A's durable pause survives and the runtime's
    /// tentative resume is rolled back before B can take the engine over.
    #[tokio::test]
    async fn activation_after_resume_enqueue_preserves_pause_and_rolls_back_the_runtime() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        let target = *fixture.connections[0].as_uuid();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, Some(target), true)
            .await
            .unwrap();
        let second = fixture.install_second_account().await;
        let (gate, reached, release) = activation_commit_gate();
        let provider = fixture.provider.clone();
        let resume_profile = profile_a.clone();
        let resume = ACTIVATION_COMMIT_TEST_GATE.scope(gate.clone(), async move {
            provider
                .set_connections_paused_for(&resume_profile, Some(target), false)
                .await
        });
        let activate = async {
            tokio::time::timeout(std::time::Duration::from_secs(2), reached)
                .await
                .expect("the queued resume reaches its worker-side admission predicate")
                .unwrap();
            let health = fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connections[0])
                .await
                .unwrap();
            assert!(
                !health.paused,
                "the runtime was tentatively resumed before its durable commit"
            );
            drop(health);
            fixture
                .provider
                .switch_session_for_test(Some(second.profile.clone()));
            gate.admitted
                .store(false, std::sync::atomic::Ordering::Release);
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(resume, activate);
        let failure = result.unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "A's durable pause survives the rejected resume"
        );
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            health.paused,
            "the tentative runtime resume was rolled back"
        );
        assert!(health.runtime.is_active());
        drop(health);
        fixture.close().await;
    }

    /// The tentative resume is undone when the final account check fails —
    /// using the runtime and admission lease the request already protects,
    /// never requiring the now-failed account check. The member's own
    /// transition into running is rolled back to the durable paused state
    /// before account B takes the engine over.
    #[tokio::test]
    async fn final_account_check_failure_undoes_the_tentative_resume_before_takeover() {
        let mut fixture = Fixture::open().await;
        fixture.attach(0, true).await;
        fixture.attach(1, true).await;
        let profile_a = fixture.provider.current_account().unwrap();
        fixture
            .provider
            .set_connections_paused_for(&profile_a, None, true)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture
            .provider
            .admission_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((reached_tx, release_rx));
        let provider = fixture.provider.clone();
        let resume_profile = profile_a.clone();
        let resume = tokio::spawn(async move {
            provider
                .set_connections_paused_for(&resume_profile, None, false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the bulk resume reaches the pre-commit window")
            .unwrap();

        // The login switch (without sign-out) exactly in that window: the
        // member was tentatively resumed but its durable commit cannot run.
        let second = fixture.install_second_account().await;
        fixture
            .provider
            .switch_session_for_test(Some(second.profile.clone()));
        release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("the held bulk resume finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Conflict);
        assert_eq!(
            failure.message,
            "The active account changed while the request was running; retry from the active account",
        );

        // The rollback is observed before B takes the engine over.
        let health = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[0])
            .await
            .unwrap();
        assert!(
            health.paused,
            "the tentative resume is undone even though the account check failed"
        );
        assert!(
            health.runtime.is_active(),
            "the rolled-back runtime is still the live one"
        );
        drop(health);
        assert_eq!(
            fixture
                .account
                .settings(format!("connection/{}/paused", fixture.connections[0]))
                .await
                .unwrap()
                .unwrap()
                .value_json,
            serde_json::Value::Bool(true),
            "the uncommitted resume never cleared the durable pause intent",
        );
        let untouched = fixture
            .provider
            .engine
            .as_ref()
            .unwrap()
            .health(fixture.connections[1])
            .await
            .unwrap();
        assert!(untouched.paused, "the next member was never touched");
        drop(untouched);

        // Only now may B take the engine over; afterwards no A runtime
        // survives in B's engine.
        let engine = fixture.provider.engine.clone().unwrap();
        let admit_provider = fixture.provider.clone();
        let admit_key = second.key;
        let admission = tokio::spawn(async move {
            admit_provider
                .ensure_engine_account(&engine, admit_key)
                .await
                .map(|_ownership| ())
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), admission)
            .await
            .expect("the takeover finishes")
            .unwrap()
            .unwrap();
        for connection in &fixture.connections {
            assert!(
                fixture
                    .provider
                    .engine
                    .as_ref()
                    .unwrap()
                    .health(*connection)
                    .await
                    .is_err(),
                "no A runtime survives in B's engine",
            );
        }
        fixture.close().await;
    }
}
