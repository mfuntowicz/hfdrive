//! The public state API.
//!
//! `StateStore` owns the control database and the single worker thread; an
//! `AccountStore` handle scopes every call to one account database. All calls
//! are async only because they queue to the worker — the worker itself never
//! awaits on I/O beyond SQLite.

use crate::error::StateError;
use crate::model::*;
use crate::store::{
    CompletionOutcome, Db, ObservationFlags, OperationResolution, OutboxTransition,
    ProbedSetupPreview, TransferUpdate,
};
use crate::worker::{Queue, Worker};
use hfdrive_core::ids::{
    AccountKey, ActionId, CommitId, ConflictId, ConnectionId, GenerationId, ItemId, OperationId,
    SetupId, SnapshotId, TransferId, VersionId,
};
use hfdrive_core::storage::{OrdinaryPath, Sha256Digest};
use std::path::{Path, PathBuf};

/// Current worker-stamped visibility/config mutation revision. A runtime
/// release compares this after acquiring its read permit and refreshes its
/// connection when a mutation committed while the database reply was delayed.
pub fn runtime_release_revision() -> u64 {
    crate::worker::runtime_release_revision()
}

/// Holds the shared release boundary through the engine's synchronous
/// unpause. Visibility/config writers take the corresponding write permit.
pub async fn acquire_runtime_release_permit() -> tokio::sync::RwLockReadGuard<'static, ()> {
    crate::worker::runtime_release().read().await
}

/// Entry point: opens (or creates) the control database and starts the single
/// database worker thread.
pub struct StateStore {
    worker: Worker,
    paths: crate::StatePaths,
}

impl StateStore {
    /// Opens the state store rooted at `paths`. Refuses foreign/newer/corrupt
    /// databases instead of recreating them.
    pub async fn open(paths: crate::StatePaths) -> Result<Self, StateError> {
        let (worker, init) = Worker::spawn(paths.clone())?;
        init.await.map_err(|_| StateError::WorkerStopped)??;
        Ok(Self { worker, paths })
    }

    fn queue(&self) -> Queue {
        self.worker.queue()
    }

    // ---- accounts and selection ---------------------------------

    pub async fn record_account(&self, record: AccountRecord) -> Result<(), StateError> {
        self.queue()
            .call(move |db| db.record_account(&record))
            .await
    }

    pub async fn get_account(
        &self,
        account: AccountKey,
    ) -> Result<Option<AccountRecord>, StateError> {
        self.queue().call(move |db| db.get_account(account)).await
    }

    pub async fn list_accounts(&self) -> Result<Vec<AccountRecord>, StateError> {
        self.queue().call(move |db| db.list_accounts()).await
    }

    pub async fn set_account_status(
        &self,
        account: AccountKey,
        status: AccountStatus,
    ) -> Result<(), StateError> {
        self.queue()
            .call(move |db| db.set_account_status(account, status))
            .await
    }

    /// The explicitly selected account, if one is recorded and selected.
    pub async fn selected_account(&self) -> Result<Option<AccountKey>, StateError> {
        self.queue().call(move |db| db.selected_account()).await
    }

    pub async fn select_account(&self, account: AccountKey) -> Result<(), StateError> {
        self.queue()
            .call(move |db| db.select_account(account))
            .await
    }

    /// Clears the selection on sign-out. Local work stays intact.
    pub async fn clear_selected_account(&self) -> Result<(), StateError> {
        self.queue()
            .call(move |db| db.clear_selected_account())
            .await
    }

    /// A handle for account-scoped persistence. The account must already be
    /// recorded; the handle never scans for credentials or databases.
    pub async fn open_account(&self, account: AccountKey) -> Result<AccountStore, StateError> {
        if self.get_account(account).await?.is_none() {
            return Err(StateError::UnknownAccount(account));
        }
        Ok(AccountStore {
            account,
            queue: self.queue(),
            paths: self.paths.clone(),
        })
    }

    // ---- setup journal ------------------------------------------

    /// Reserves a durable draft setup bound to an account and exact binding.
    /// Idempotent on the operation id; the same operation with a different
    /// request is a conflict. Drafts are not registered connections.
    pub async fn reserve_setup(&self, draft: SetupDraft) -> Result<SetupReservation, StateError> {
        self.queue().call(move |db| db.reserve_setup(&draft)).await
    }

    pub async fn get_setup(&self, setup_id: SetupId) -> Result<Option<SetupRecord>, StateError> {
        self.queue().call(move |db| db.get_setup(setup_id)).await
    }

    pub async fn get_setup_by_connection(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| db.get_setup_by_connection(connection_id))
            .await
    }

    /// Reads a setup and allocates its status-observation order in the same
    /// primary-worker job. Delaying delivery of this reply cannot make an old
    /// reviewed visibility outrank a newer read.
    pub async fn observed_setup_by_connection(
        &self,
        connection_id: ConnectionId,
    ) -> Result<(Option<SetupRecord>, u64), StateError> {
        self.queue()
            .call(move |db| {
                let setup = db.get_setup_by_connection(connection_id)?;
                let observation_revision = crate::worker::next_status_observation_revision();
                Ok((setup, observation_revision))
            })
            .await
    }

    pub async fn list_setups(
        &self,
        account: Option<AccountKey>,
    ) -> Result<Vec<SetupRecord>, StateError> {
        self.queue().call(move |db| db.list_setups(account)).await
    }

    /// Advances a draft through its phase chain (forward only).
    pub async fn advance_setup(
        &self,
        setup_id: SetupId,
        phase: SetupPhase,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| db.advance_setup(setup_id, phase))
            .await
    }

    /// Records the setup's immutable publication-credential file reference.
    /// The first reference fences it into the existing accepted preview;
    /// replacing one invalidates prior probe and preview evidence.
    pub async fn record_setup_credentials(
        &self,
        setup_id: SetupId,
        credential_ref: CredentialRef,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| db.record_setup_credentials(setup_id, credential_ref))
            .await
    }

    /// Stages a protected replacement on an existing connected drive without
    /// changing its active credentials or admitting another local root.
    pub async fn stage_storage_repair_credentials(
        &self,
        setup_id: SetupId,
        operation_id: OperationId,
        credential_ref: CredentialRef,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| {
                db.stage_storage_repair_credentials(setup_id, operation_id, credential_ref)
            })
            .await
    }

    /// Reads the exact pending pair and staging operation independently of the
    /// connected preview that may have replaced its consent evidence.
    pub async fn pending_storage_repair_credentials(
        &self,
        setup_id: SetupId,
    ) -> Result<Option<(OperationId, CredentialRef)>, StateError> {
        self.queue()
            .call(move |db| db.pending_storage_repair_credentials(setup_id))
            .await
    }

    pub async fn record_probe_evidence(
        &self,
        setup_id: SetupId,
        evidence: serde_json::Value,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| db.record_probe_evidence(setup_id, evidence))
            .await
    }

    /// Records post-consent evidence only while the exact credential reference
    /// and generation measured by that probe remain current.
    pub async fn record_probe_evidence_for(
        &self,
        setup_id: SetupId,
        evidence_generation: u64,
        credential_ref: CredentialRef,
        evidence: serde_json::Value,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| {
                db.record_probe_evidence_for(
                    setup_id,
                    evidence_generation,
                    credential_ref,
                    evidence,
                )
            })
            .await
    }

    /// Commits one successful storage repair: the connected connection's
    /// supplemental credential reference moves to the staged record and the
    /// fresh capability evidence lands on its setup journal in one account
    /// transaction guarded by the previously observed reference. `Ok(None)`
    /// reports the lost guard race — nothing was committed. Root, workspace,
    /// mode, durable work, local observations and scan evidence are never
    /// touched.
    pub async fn commit_storage_repair(
        &self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| {
                db.commit_storage_repair(
                    connection_id,
                    expected_ref,
                    credential_ref,
                    probe_evidence,
                )
            })
            .await
    }

    /// Runs the same repair commit with an account-activation fence evaluated
    /// inside the worker job, immediately before any durable mutation.
    pub fn commit_storage_repair_if<F>(
        &self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
        admitted: F,
    ) -> impl Future<Output = Result<Option<SetupRecord>, StateError>> + Send + 'static
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let queue = self.queue();
        async move {
            queue
                .call(move |db| {
                    db.commit_storage_repair_if(
                        connection_id,
                        expected_ref,
                        credential_ref,
                        probe_evidence,
                        admitted,
                    )
                })
                .await
        }
    }

    /// Commits a self-source repair only while the exact staged credential
    /// operation it verified is still pending. The pending operation is
    /// consumed atomically with the credential and evidence update.
    pub fn commit_staged_storage_repair_if<F>(
        &self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
        expected_staged_operation: OperationId,
        admitted: F,
    ) -> impl Future<Output = Result<Option<SetupRecord>, StateError>> + Send + 'static
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let queue = self.queue();
        async move {
            queue
                .call(move |db| {
                    db.commit_staged_storage_repair_if(
                        connection_id,
                        expected_ref,
                        credential_ref,
                        probe_evidence,
                        Some(expected_staged_operation),
                        admitted,
                    )
                })
                .await
        }
    }

    /// Persists newly observed visibility and its separate release consent,
    /// guarded by both the worker-side activation fence and the exact durable
    /// visibility revision read before the remote observation.
    ///
    /// The tuple contains `(installed_revision, accepted_release_revision,
    /// quiesce_visibility_revision)`. The first is present only when this exact
    /// observation advanced the journal, the second only when it also permits
    /// a runtime release, and the third only while the resulting durable state
    /// is Public with consent outstanding. The provider revalidates that block
    /// under the runtime read permit before pausing; a stale refusal therefore
    /// cannot pause a newer accepted release.
    pub async fn record_connected_visibility_if<F>(
        &self,
        connection_id: ConnectionId,
        public: bool,
        expected_revision: u64,
        accept_public_history: bool,
        admitted: F,
    ) -> Result<(Option<u64>, Option<u64>, Option<u64>), StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.queue()
            .call_runtime_release(move |db| {
                db.record_connected_visibility_if(
                    connection_id,
                    public,
                    expected_revision,
                    accept_public_history,
                    admitted,
                )
            })
            .await
    }

    /// Attaches the local-root proof and access mode selected at preview time.
    pub async fn attach_setup_preview(
        &self,
        setup_id: SetupId,
        preview: serde_json::Value,
        root_path: PathBuf,
        mode: ConnectionMode,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call_runtime_release(move |db| {
                db.attach_setup_preview(setup_id, preview, root_path, mode)
            })
            .await
    }

    /// Persists a preview only if `expected_review` (preview ID and credential
    /// generation) is still current and its remote root still equals the
    /// connection's durable root at the worker-side write. `Ok(None)` changes
    /// nothing and asks the caller to require a fresh review.
    pub async fn attach_setup_preview_guarded(
        &self,
        setup_id: SetupId,
        expected_review: Option<(SetupId, u64)>,
        preview: serde_json::Value,
        root_path: PathBuf,
        mode: ConnectionMode,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call_runtime_release(move |db| {
                db.attach_setup_preview_guarded(setup_id, expected_review, preview, root_path, mode)
            })
            .await
    }

    /// Journals the exact reviewed binding identity before dispatching its
    /// guarded create. The marker survives later consent/credential changes.
    pub async fn dispatch_setup_binding(
        &self,
        setup_id: SetupId,
        preview_id: SetupId,
        evidence_generation: u64,
        operation_id: OperationId,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| {
                db.dispatch_setup_binding(setup_id, preview_id, evidence_generation, operation_id)
            })
            .await
    }

    /// Confirms a live observation of the exact binding independently of
    /// whichever consent document or credential generation is current.
    pub async fn confirm_setup_binding(
        &self,
        setup_id: SetupId,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| db.confirm_setup_binding(setup_id))
            .await
    }

    /// Confirms only the create attempt that still owns the atomic claim.
    pub async fn confirm_setup_binding_create(
        &self,
        setup_id: SetupId,
        operation_id: OperationId,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| db.confirm_setup_binding_create(setup_id, operation_id))
            .await
    }

    /// Settles an unanswered create, or records a definitive service refusal
    /// as proven non-creation. Both outcomes release only their own claim so a
    /// later reviewed retry can use the same reservation and immutable IDs.
    pub async fn settle_setup_binding_create(
        &self,
        setup_id: SetupId,
        operation_id: OperationId,
        proven_noncreation: bool,
    ) -> Result<Option<SetupRecord>, StateError> {
        self.queue()
            .call(move |db| {
                db.settle_setup_binding_create(setup_id, operation_id, proven_noncreation)
            })
            .await
    }

    pub async fn record_created_resources(
        &self,
        setup_id: SetupId,
        resources: Vec<CreatedResource>,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| db.record_created_resources(setup_id, resources))
            .await
    }

    pub async fn fail_setup(
        &self,
        setup_id: SetupId,
        reason: String,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call(move |db| db.fail_setup(setup_id, reason))
            .await
    }

    /// Explicitly re-activates a failed setup and completes whichever journal
    /// side is missing. Never automatic.
    pub async fn resume_setup(&self, setup_id: SetupId) -> Result<SetupRecord, StateError> {
        self.queue().call(move |db| db.resume_setup(setup_id)).await
    }

    /// Commits a setup to the connection registry in both databases,
    /// idempotently and in separate journal commits.
    pub async fn finalize_setup(&self, setup_id: SetupId) -> Result<SetupRecord, StateError> {
        self.queue()
            .call_runtime_release(move |db| db.finalize_setup(setup_id))
            .await
    }

    /// Finalizes only the exact accepted preview and activation revision that
    /// are still current when the worker executes the mutation.
    pub async fn finalize_setup_preview<F>(
        &self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        admitted: F,
    ) -> Result<Option<SetupRecord>, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.queue()
            .call_runtime_release(move |db| {
                db.finalize_setup_preview(
                    setup_id,
                    preview_id,
                    root_path,
                    mode,
                    evidence_generation,
                    admitted,
                )
            })
            .await
    }

    /// Finalizes the exact review and the immutable credential reference that
    /// its post-consent probe actually measured.
    // Keep the established public state API; the worker-side fence is grouped
    // so its implementation does not repeat this positional parameter list.
    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_setup_preview_probed<F>(
        &self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        probed_credential: CredentialRef,
        admitted: F,
    ) -> Result<Option<SetupRecord>, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.queue()
            .call_runtime_release(move |db| {
                db.finalize_setup_preview_probed(
                    setup_id,
                    ProbedSetupPreview {
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        credential: probed_credential,
                    },
                    admitted,
                )
            })
            .await
    }

    pub async fn reconcile_setup_commits(
        &self,
        setup_id: SetupId,
    ) -> Result<SetupRecord, StateError> {
        self.queue()
            .call_runtime_release(move |db| db.reconcile_setup_commits(setup_id))
            .await
    }

    /// Reconciles only the exact accepted connected replay still current at
    /// the worker-side durable effect.
    pub async fn reconcile_setup_commits_preview<F>(
        &self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        admitted: F,
    ) -> Result<Option<SetupRecord>, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.queue()
            .call_runtime_release(move |db| {
                db.reconcile_setup_commits_preview(
                    setup_id,
                    preview_id,
                    root_path,
                    mode,
                    evidence_generation,
                    admitted,
                )
            })
            .await
    }

    /// Reconciles a connected replay only while its exact probed credential
    /// reference remains current at the worker-side effect.
    // Keep the established public state API; the worker-side fence is grouped
    // so its implementation does not repeat this positional parameter list.
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile_setup_commits_preview_probed<F>(
        &self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        probed_credential: CredentialRef,
        admitted: F,
    ) -> Result<Option<SetupRecord>, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        self.queue()
            .call_runtime_release(move |db| {
                db.reconcile_setup_commits_preview_probed(
                    setup_id,
                    ProbedSetupPreview {
                        preview_id,
                        root_path,
                        mode,
                        evidence_generation,
                        credential: probed_credential,
                    },
                    admitted,
                )
            })
            .await
    }

    /// Reconciles the connection registry after a crash or restart.
    pub async fn reconcile_connections(&self) -> Result<Vec<ConnectionRecord>, StateError> {
        self.queue()
            .call_runtime_release(move |db| db.reconcile_connections())
            .await
    }

    // ---- operation ledger ---------------------------------------

    /// Reserves one operation id for one exact request. A repeat of the same
    /// request replays the persisted record; a different request conflicts. An
    /// interrupted external operation is never replayed automatically.
    pub async fn begin_operation(
        &self,
        request: BeginOperationRequest,
    ) -> Result<BeginOutcome, StateError> {
        self.queue()
            .call(move |db| db.begin_operation(&request))
            .await
    }

    pub async fn get_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<Option<OperationRecord>, StateError> {
        self.queue()
            .call(move |db| db.get_operation(operation_id))
            .await
    }

    /// Records that the operation's external effect may now be in flight.
    pub async fn mark_dispatched(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationRecord, StateError> {
        self.queue()
            .call(move |db| db.mark_dispatched(operation_id))
            .await
    }

    pub async fn finish_operation(
        &self,
        operation_id: OperationId,
        result: serde_json::Value,
    ) -> Result<OperationRecord, StateError> {
        self.queue()
            .call(move |db| db.finish_operation(operation_id, &result))
            .await
    }

    pub async fn fail_operation(
        &self,
        operation_id: OperationId,
        error_code: String,
    ) -> Result<OperationRecord, StateError> {
        self.queue()
            .call(move |db| db.fail_operation(operation_id, &error_code))
            .await
    }

    pub async fn abandon_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<OperationRecord, StateError> {
        self.queue()
            .call(move |db| db.abandon_operation(operation_id))
            .await
    }

    /// Resolves an interrupted external operation after the caller recovered
    /// the truth about its effect. Explicit, never automatic.
    pub async fn reconcile_operation(
        &self,
        operation_id: OperationId,
        resolution: OperationResolution,
    ) -> Result<OperationRecord, StateError> {
        self.queue()
            .call(move |db| db.reconcile_operation(operation_id, resolution))
            .await
    }

    pub async fn pending_external_operations(&self) -> Result<Vec<OperationRecord>, StateError> {
        self.queue()
            .call(move |db| db.pending_external_operations())
            .await
    }

    // ---- global settings ----------------------------------------

    pub async fn set_settings(
        &self,
        scope_id: String,
        value: serde_json::Value,
        expected_revision: Option<u64>,
    ) -> Result<SettingsRow, StateError> {
        self.queue()
            .call(move |db| db.set_settings(None, &scope_id, &value, expected_revision))
            .await
    }

    pub async fn settings(&self, scope_id: String) -> Result<Option<SettingsRow>, StateError> {
        self.queue()
            .call(move |db| db.settings(None, &scope_id))
            .await
    }

    // ---- lifetime -----------------------------------------------

    /// Checkpoints the WAL of every open database.
    pub async fn checkpoint(&self) -> Result<(), StateError> {
        self.queue().call(move |db: &mut Db| db.checkpoint()).await
    }

    /// Drains the queued commands, checkpoints the WAL of every open database,
    /// and stops the worker thread before returning.
    pub async fn close(mut self) -> Result<(), StateError> {
        self.worker.shutdown().await?;
        self.worker.join().await
    }
}

/// Account-scoped persistence. Clonable; every method queues one command on
/// the shared worker.
#[derive(Clone)]
pub struct AccountStore {
    account: AccountKey,
    queue: Queue,
    paths: crate::StatePaths,
}

impl AccountStore {
    pub fn account_key(&self) -> AccountKey {
        self.account
    }

    pub fn paths(&self) -> &crate::StatePaths {
        &self.paths
    }

    // ---- connections and baselines ------------------------------

    pub async fn get_connection(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Option<ConnectionRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.get_connection(account, connection_id))
            .await
    }

    /// Reads the release gate and stamps the visibility/config revision in the
    /// same worker job. The caller holds the shared read permit through the
    /// actual engine unpause and refreshes if the revision advances after this
    /// reply.
    pub async fn get_connection_for_runtime_release(
        &self,
        connection_id: ConnectionId,
    ) -> Result<(Option<ConnectionRecord>, u64), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                let record = db.get_connection(account, connection_id)?;
                let revision = crate::worker::runtime_release_revision();
                Ok((record, revision))
            })
            .await
    }

    pub async fn list_connections(&self) -> Result<Vec<ConnectionRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue.call(move |db| db.list_connections(account)).await
    }

    pub async fn set_connection_root(
        &self,
        connection_id: ConnectionId,
        root_path: PathBuf,
    ) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_connection_root(account, connection_id, Path::new(&root_path)))
            .await
    }

    /// Unlinks one connection from this account. The account-local
    /// `connections` row (cascading every connection-scoped work table) and
    /// the abandonment of its setup intent commit in one account transaction;
    /// the control-side connection mirror and `setup_registry` abandonment
    /// follow in that order, so a crash leaves control residue that
    /// [`StateStore::reconcile_connections`] repairs later. Only state rows
    /// are removed: physical snapshots, recovery files and credential
    /// envelopes are never touched.
    pub async fn remove_connection(&self, connection_id: ConnectionId) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.remove_connection(account, connection_id))
            .await
    }

    pub async fn baseline(
        &self,
        connection_id: ConnectionId,
    ) -> Result<PublicationBaseline, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.baseline(account, connection_id))
            .await
    }

    /// Reads the status baseline and scan epoch in one SQLite statement.
    pub async fn status_evidence(
        &self,
        connection_id: ConnectionId,
    ) -> Result<ConnectionStatusEvidence, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                let mut evidence = db.status_evidence(account, connection_id)?;
                evidence.observation_revision = crate::worker::next_status_observation_revision();
                Ok(evidence)
            })
            .await
    }

    /// Advances one publication baseline. `Applied` is refused while local
    /// actions are still pending.
    pub async fn set_baseline(
        &self,
        connection_id: ConnectionId,
        kind: BaselineKind,
        commit: Option<CommitId>,
    ) -> Result<PublicationBaseline, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_baseline(account, connection_id, kind, commit))
            .await
    }

    // ---- outbox -------------------------------------------------

    pub async fn record_outbox(&self, entry: OutboxEntry) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_outbox(account, &entry))
            .await
    }

    /// Atomically register a local item, advance its generation, and queue work.
    pub async fn record_observed_work(
        &self,
        item: Option<ItemRecord>,
        entry: OutboxEntry,
        usn: Option<u64>,
    ) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_observed_work(account, item.as_ref(), entry, usn))
            .await
    }

    /// Remember the provider's own metadata transition without creating an edit.
    pub async fn update_observed_usn(
        &self,
        connection: ConnectionId,
        item: ItemId,
        generation: u64,
        usn: u64,
    ) -> Result<bool, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.update_observed_usn(account, connection, item, generation, usn))
            .await
    }

    pub async fn outbox_entry(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> Result<Option<OutboxEntry>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.outbox_entry(account, connection_id, operation_id))
            .await
    }

    pub async fn list_outbox(
        &self,
        connection_id: ConnectionId,
        state: Option<OutboxState>,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_outbox(account, connection_id, state, limit))
            .await
    }

    /// Active durable work only: every non-`Complete` row of one connection in
    /// the durable oldest-first `(created_at_ms, operation_id)` order the
    /// scheduling rounds drive them in, capped at `limit` rows. Completed
    /// history stays in the table for durability but is excluded in SQL: it is
    /// never scanned, deserialized or sorted by an active pass. `limit` bounds
    /// the returned rows (`0` yields none); `u32::MAX` drains every active row,
    /// whose count is bounded by in-flight work rather than by retained
    /// history.
    pub async fn list_active_outbox(
        &self,
        connection_id: ConnectionId,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_active_outbox(account, connection_id, limit))
            .await
    }

    /// Atomically replaces one still-uncaptured observed intent with a newer
    /// observation of the same item.
    pub async fn record_observed_work_replacing(
        &self,
        item: Option<ItemRecord>,
        entry: OutboxEntry,
        usn: Option<u64>,
        replaced: OperationId,
    ) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.record_observed_work_replacing(account, item.as_ref(), entry, usn, replaced)
            })
            .await
    }

    /// Active durable work for one item, oldest first.
    pub async fn active_outbox_for_item(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.active_outbox_for_item(account, connection_id, item_id, limit))
            .await
    }

    pub async fn work_counts(
        &self,
        connection_id: ConnectionId,
    ) -> Result<ConnectionWorkCounts, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.work_counts(account, connection_id))
            .await
    }

    pub async fn storage_counts(
        &self,
        connection_id: ConnectionId,
    ) -> Result<ConnectionStorageCounts, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.storage_counts(account, connection_id))
            .await
    }

    /// Reads both aggregate count families in one SQLite snapshot and stamps
    /// them under the account-wide aggregate-reader permit. The permit spans
    /// isolated StateStore workers, so cold targeted/full readers cannot give
    /// an older observation the newer stamp.
    pub async fn observed_aggregate_counts(
        &self,
        connection_id: ConnectionId,
    ) -> Result<(ConnectionWorkCounts, ConnectionStorageCounts, u64), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        let reader = crate::worker::aggregate_reader(account);
        let permit = reader.lock_owned().await;
        queue
            .call(move |db| {
                // The queued closure owns the permit. Dropping the async
                // reply cannot release it before the worker has read and
                // stamped this observation.
                let _permit = permit;
                let (work, storage) = db.aggregate_counts(account, connection_id)?;
                let observation_revision = crate::worker::next_status_observation_revision();
                Ok((work, storage, observation_revision))
            })
            .await
    }

    pub async fn transition_outbox(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
        transition: OutboxTransition,
    ) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.transition_outbox(account, connection_id, operation_id, transition))
            .await
    }

    /// Records one entry's retry classification and deadline without
    /// advancing its durable state. Capture/upload failures happen before a
    /// legal state transition exists, so the retry is scheduled separately:
    /// the entry's state, snapshot, payload and candidate evidence stay
    /// exactly as they were.
    pub async fn schedule_outbox_retry(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
        retry_class: RetryClass,
        next_attempt_at_ms: Option<u64>,
    ) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.schedule_outbox_retry(
                    account,
                    connection_id,
                    operation_id,
                    retry_class,
                    next_attempt_at_ms,
                )
            })
            .await
    }

    /// Drops one entry's parked retry classification and deadline in **any**
    /// durable outbox state, without advancing its state or touching any
    /// other evidence. A user-requested immediate retry drops timers no legal
    /// state transition may carry.
    pub async fn clear_outbox_retry(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> Result<OutboxEntry, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.clear_outbox_retry(account, connection_id, operation_id))
            .await
    }

    /// Completes one operation's local side. The outbox completion, the
    /// generation-guarded dirty clear (only when the observed generation still
    /// matches; a newer generation stays dirty and yields
    /// [`CompletionOutcome::CompletedWithNewerGeneration`]) and the bound
    /// capture's retirement to `Consumed` commit as one transaction.
    pub async fn complete_outbox(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> Result<CompletionOutcome, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.complete_outbox(account, connection_id, operation_id))
            .await
    }

    /// Completes a delete intent only after the caller proved its item still
    /// exists locally. This is convergence without a remote tombstone, not a
    /// general-purpose shortcut through the publication state machine.
    pub async fn complete_abandoned_delete(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> Result<CompletionOutcome, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.complete_abandoned_delete(account, connection_id, operation_id))
            .await
    }

    // ---- snapshots ----------------------------------------------

    pub async fn begin_snapshot(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        path: PathBuf,
    ) -> Result<SnapshotRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.begin_snapshot(account, connection_id, snapshot_id, Path::new(&path))
            })
            .await
    }

    /// Binds an in-flight capture to the outbox operation it serves, without
    /// changing `begin_snapshot`. A capture serves exactly one operation;
    /// re-binding the same operation is idempotent, a different one is refused.
    pub async fn bind_snapshot_operation(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        operation_id: OperationId,
    ) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.bind_snapshot_operation(account, connection_id, snapshot_id, operation_id)
            })
            .await
    }

    pub async fn complete_snapshot(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        size: u64,
        sha256: Sha256Digest,
    ) -> Result<SnapshotRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.complete_snapshot(account, connection_id, snapshot_id, size, sha256))
            .await
    }

    pub async fn set_snapshot_status(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        status: SnapshotStatus,
    ) -> Result<SnapshotRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_snapshot_status(account, connection_id, snapshot_id, status))
            .await
    }

    pub async fn snapshot(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> Result<Option<SnapshotRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.snapshot(account, connection_id, snapshot_id))
            .await
    }

    pub async fn list_snapshots(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Vec<SnapshotRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_snapshots(account, connection_id))
            .await
    }

    /// Staged captures (`Capturing`/`Ready`) that unfinished work for `item_id`
    /// still references as its payload source. Scope is exactly the requested
    /// item: unrelated retained captures and captures whose consumer already
    /// finished never show up here. This is the only dependency notion the
    /// Free Space gate uses.
    pub async fn snapshot_dependencies(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> Result<Vec<SnapshotRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.snapshot_dependencies(account, connection_id, item_id))
            .await
    }

    /// Retires a finished capture to `Consumed`, only after all durable
    /// consumers of its bytes have finished. Idempotent; the staged bytes are
    /// **never** deleted here (rows and bytes stay until a proven-gone byte
    /// reclamation records [`Self::retire_snapshot_released`]).
    pub async fn retire_snapshot_consumed(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> Result<SnapshotRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.retire_snapshot_consumed(account, connection_id, snapshot_id))
            .await
    }

    /// Records that a retired capture's staged bytes are physically gone.
    /// Like [`Self::retire_snapshot_consumed`] this never deletes anything:
    /// byte reclamation happens outside the state layer and is recorded here.
    pub async fn retire_snapshot_released(
        &self,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> Result<SnapshotRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.retire_snapshot_released(account, connection_id, snapshot_id))
            .await
    }

    // ---- transfers ----------------------------------------------

    pub async fn record_transfer(
        &self,
        transfer: TransferRecord,
    ) -> Result<TransferRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_transfer(account, &transfer))
            .await
    }

    /// Test seam: the next transfer-journal write fails. Armed at the moment
    /// a session parks, so a failed-checkpoint handoff test exercises the
    /// exact write instead of racing a polling window.
    pub async fn fail_next_transfer_journal(&self) -> Result<(), StateError> {
        let queue = self.queue.clone();
        queue.call(move |db| db.fail_next_transfer_journal()).await
    }

    /// Test seam: the transfer-journal write that carries a crossed ingestion
    /// checkpoint fails; capture evidence and live progress persists land
    /// normally. Armed before a flow starts, so a failed-checkpoint handoff
    /// test targets the exact write without racing the flow's own persists.
    pub async fn fail_next_ingested_checkpoint_journal(&self) -> Result<(), StateError> {
        let queue = self.queue.clone();
        queue
            .call(move |db| db.fail_next_ingested_checkpoint_journal())
            .await
    }

    /// Clear a freshly admitted attempt's stale errors as a unit — the
    /// owning operation's outbox failure and its transfer rows' journal
    /// failures. Dispatch admits a retry without any transition or progress
    /// write (a bind-only retry writes neither), so this is where the
    /// previous attempt's `Failed` retires. Callers skip genuinely parked
    /// work: a queued/auth/user-parked row keeps its classification.
    pub async fn clear_admitted_attempt_errors(
        &self,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.clear_admitted_attempt_errors(account, connection_id, operation_id))
            .await
    }

    pub async fn update_transfer(
        &self,
        connection_id: ConnectionId,
        transfer_id: TransferId,
        state: TransferState,
        logical_bytes: u64,
        wire_bytes: u64,
        sdk_resume_json: Option<serde_json::Value>,
    ) -> Result<TransferRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.update_transfer(
                    account,
                    connection_id,
                    transfer_id,
                    TransferUpdate {
                        state,
                        logical_bytes,
                        wire_bytes,
                        sdk_resume_json: sdk_resume_json.as_ref(),
                    },
                )
            })
            .await
    }

    pub async fn transfer(
        &self,
        connection_id: ConnectionId,
        transfer_id: TransferId,
    ) -> Result<Option<TransferRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.transfer(account, connection_id, transfer_id))
            .await
    }

    // ---- commits and history ------------------------------------

    pub async fn record_commit(&self, commit: CommitRecord) -> Result<CommitRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_commit(account, &commit))
            .await
    }

    pub async fn set_commit_status(
        &self,
        connection_id: ConnectionId,
        commit_id: CommitId,
        status: CommitStatus,
    ) -> Result<CommitRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_commit_status(account, connection_id, commit_id, status))
            .await
    }

    pub async fn commit(
        &self,
        connection_id: ConnectionId,
        commit_id: CommitId,
    ) -> Result<Option<CommitRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.commit(account, connection_id, commit_id))
            .await
    }

    /// Walks retained committed ancestry; resumable through `after`.
    pub async fn list_ancestry(
        &self,
        connection_id: ConnectionId,
        from: Option<CommitId>,
        after: Option<CommitId>,
        limit: u32,
    ) -> Result<Vec<CommitRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_ancestry(account, connection_id, from, after, limit))
            .await
    }

    // ---- event cursors and scan safety --------------------------

    pub async fn init_event_cursor(
        &self,
        connection_id: ConnectionId,
        volume_id: String,
        journal_id: String,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.init_event_cursor(account, connection_id, &volume_id, &journal_id))
            .await
    }

    /// Durable HEAD invalidation; the invalidation lands before the cursor.
    pub async fn record_head_invalidation(
        &self,
        connection_id: ConnectionId,
        cursor: Option<String>,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_head_invalidation(account, connection_id, cursor.as_deref()))
            .await
    }

    /// Clears only the invalidation generation covered by the completed read.
    pub async fn ack_head_refresh(
        &self,
        connection_id: ConnectionId,
        generation: u64,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.ack_head_refresh(account, connection_id, generation))
            .await
    }

    pub async fn reconciliation_work(
        &self,
        connection_id: ConnectionId,
        now_ms: u64,
    ) -> Result<ReconciliationWork, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.reconciliation_work(account, connection_id, now_ms))
            .await
    }

    pub async fn begin_scan(
        &self,
        connection_id: ConnectionId,
        volume_id: String,
        journal_id: String,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.begin_scan(account, connection_id, &volume_id, &journal_id))
            .await
    }

    pub async fn complete_scan(
        &self,
        connection_id: ConnectionId,
        usn_cursor: Option<u64>,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.complete_scan(account, connection_id, usn_cursor))
            .await
    }

    /// Overflow, reset, denial, or unavailable volume: deletion evidence is
    /// invalid until a fresh completed scan.
    pub async fn invalidate_scan(
        &self,
        connection_id: ConnectionId,
    ) -> Result<ScanState, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.invalidate_scan(account, connection_id))
            .await
    }

    pub async fn scan_state(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Option<ScanState>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.scan_state(account, connection_id))
            .await
    }

    // ---- conflicts ----------------------------------------------

    pub async fn record_conflict(
        &self,
        conflict: ConflictRecord,
    ) -> Result<ConflictRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_conflict(account, &conflict))
            .await
    }

    pub async fn resolve_conflict(
        &self,
        connection_id: ConnectionId,
        conflict_id: ConflictId,
        resolution: ConflictResolution,
    ) -> Result<ConflictRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.resolve_conflict(account, connection_id, conflict_id, resolution))
            .await
    }

    pub async fn conflict(
        &self,
        connection_id: ConnectionId,
        conflict_id: ConflictId,
    ) -> Result<Option<ConflictRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.conflict(account, connection_id, conflict_id))
            .await
    }

    pub async fn list_conflicts(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Vec<ConflictRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_conflicts(account, connection_id))
            .await
    }

    // ---- local actions ------------------------------------------

    pub async fn record_local_action(
        &self,
        action: LocalAction,
    ) -> Result<LocalAction, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_local_action(account, &action))
            .await
    }

    pub async fn set_local_action_state(
        &self,
        connection_id: ConnectionId,
        action_id: ActionId,
        state: LocalActionState,
    ) -> Result<LocalAction, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_local_action_state(account, connection_id, action_id, state))
            .await
    }

    /// Commits Applied/Recovered together with generation-zero clean presence
    /// and action-error clearing. For a non-delete action expecting generation
    /// zero, the caller must prove the target is present and supply its current
    /// USN (None only when the filesystem cannot provide one). Newer local
    /// generations are untouched; failure rolls back every part of completion.
    pub async fn complete_local_action(
        &self,
        connection_id: ConnectionId,
        action_id: ActionId,
        completion: LocalActionState,
        observed_usn: Option<u64>,
    ) -> Result<LocalAction, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.complete_local_action(
                    account,
                    connection_id,
                    action_id,
                    completion,
                    observed_usn,
                )
            })
            .await
    }

    pub async fn local_action(
        &self,
        connection_id: ConnectionId,
        action_id: ActionId,
    ) -> Result<Option<LocalAction>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.local_action(account, connection_id, action_id))
            .await
    }

    pub async fn list_local_actions(
        &self,
        connection_id: ConnectionId,
        state: Option<LocalActionState>,
    ) -> Result<Vec<LocalAction>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_local_actions(account, connection_id, state))
            .await
    }

    pub async fn pending_local_actions(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Vec<LocalAction>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.pending_local_actions(account, connection_id))
            .await
    }

    // ---- observations -------------------------------------------

    /// Records a local observation: a new durable generation, dirty set.
    pub async fn bump_observation(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        observed_usn: Option<u64>,
    ) -> Result<LocalObservation, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.bump_observation(account, connection_id, item_id, observed_usn))
            .await
    }

    /// Records proven clean presence only for an unmaterialized generation.
    /// Returns false for a missing, excluded, or newer observation; newer
    /// dirty work and all selection/pin flags are never overwritten.
    pub async fn record_materialized(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        observed_usn: Option<u64>,
    ) -> Result<bool, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.record_materialized(account, connection_id, item_id, observed_usn))
            .await
    }

    pub async fn set_observation_flags(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        flags: ObservationFlags,
    ) -> Result<LocalObservation, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_observation_flags(account, connection_id, item_id, flags))
            .await
    }

    /// Journals the exclusion flag for a root item and every registered
    /// descendant in one account transaction, creating clean generation-zero
    /// observations for previously unobserved items. Returns `false` without
    /// changing any row if exclusion encounters dirty or pin-requested work.
    /// Inclusion resets previously excluded members' generation and USN so
    /// their local absence is not deletion evidence. Replaying inclusion does
    /// not reset newly observed work. Neither transition creates remote intent
    /// or changes item revisions, dirty/pin state, or deletion flags.
    pub async fn set_subtree_excluded(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        excluded: bool,
    ) -> Result<bool, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_subtree_excluded(account, connection_id, item_id, excluded))
            .await
    }

    pub async fn observation(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> Result<Option<LocalObservation>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.observation(account, connection_id, item_id))
            .await
    }

    // ---- common bases -------------------------------------------

    /// Stores (or replaces) the remembered base item record verbatim: `item_json` holds
    /// canonical format bytes and is never re-serialized by the state layer.
    pub async fn put_common_base(
        &self,
        record: CommonBaseRecord,
    ) -> Result<CommonBaseRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.put_common_base(account, &record))
            .await
    }

    /// One worker command and one SQLite transaction for a whole sealed
    /// common-base namespace: every record lands or none does, so a commit's
    /// base never persists half-written. The returned flags report per record
    /// whether a row was actually written: a record whose stored `item_json`
    /// already matches byte-for-byte is not rewritten and reports `false`.
    /// Rows absent from the batch are never removed — per-commit history is
    /// durable work, not a cache.
    pub async fn put_common_bases(
        &self,
        records: Vec<CommonBaseRecord>,
    ) -> Result<Vec<bool>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.put_common_bases(account, &records))
            .await
    }

    pub async fn get_common_base(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
        commit_id: CommitId,
    ) -> Result<Option<CommonBaseRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.get_common_base(account, connection_id, item_id, commit_id))
            .await
    }

    /// Lists one sealed common-base namespace, not records from other commits.
    pub async fn list_common_bases(
        &self,
        connection_id: ConnectionId,
        commit_id: CommitId,
    ) -> Result<Vec<CommonBaseRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_common_bases(account, connection_id, commit_id))
            .await
    }

    // ---- items --------------------------------------------------

    pub async fn upsert_item(&self, item: ItemRecord) -> Result<ItemRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue.call(move |db| db.upsert_item(account, &item)).await
    }

    /// One worker command and one SQLite transaction for a whole registry
    /// write: every record lands or none does. The returned flags report per
    /// record whether a row was actually written: a record whose stored row
    /// already equals the requested record column-for-column is not rewritten
    /// and reports `false`; a differing (or new) record reports `true`. Rows
    /// absent from the batch are never removed: the registry must keep every
    /// item durable work refers to.
    pub async fn upsert_items(&self, items: Vec<ItemRecord>) -> Result<Vec<bool>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue.call(move |db| db.upsert_items(account, &items)).await
    }

    pub async fn excluded_observations(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Vec<LocalObservation>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.excluded_observations(account, connection_id))
            .await
    }

    /// Included live items whose local presence has not been observed since
    /// selection. Callers must still check ancestor exclusions and the actual
    /// filesystem before planning materialization.
    pub async fn unmaterialized_items(
        &self,
        connection_id: ConnectionId,
    ) -> Result<Vec<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.unmaterialized_items(account, connection_id))
            .await
    }

    /// Complete connection traversal for maintenance operations such as
    /// preservation-proven unlink. Not used by health polling.
    pub async fn list_all_items(
        &self,
        connection_id: ConnectionId,
        include_deleted: bool,
    ) -> Result<Vec<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_all_items(account, connection_id, include_deleted))
            .await
    }

    pub async fn item(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> Result<Option<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.item(account, connection_id, item_id))
            .await
    }

    /// Root-to-item ancestry in one recursive database query. The caller
    /// validates the root and depth so cycles never become local paths.
    pub async fn item_ancestry(
        &self,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> Result<Vec<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.item_ancestry(account, connection_id, item_id))
            .await
    }

    /// Resolves the item currently bound to a content version (live item
    /// preferred, deterministic ordering), for download transfer naming when
    /// no operation identifies an item.
    pub async fn item_for_version(
        &self,
        connection_id: ConnectionId,
        version_id: VersionId,
    ) -> Result<Option<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.item_for_version(account, connection_id, version_id))
            .await
    }

    pub async fn list_children(
        &self,
        connection_id: ConnectionId,
        parent_id: Option<ItemId>,
        include_deleted: bool,
    ) -> Result<Vec<ItemRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_children(account, connection_id, parent_id, include_deleted))
            .await
    }

    // ---- path agreement mirror ---------------------------------

    /// Inserts the local mirror of one shared path-agreement record. CAS on
    /// absence: a row that already exists is never overwritten here and
    /// reports `RevisionMismatch { expected: 0, actual: stored }` (revision 0
    /// means absent; records start at 1). The row key is
    /// `path_agreement::path_hash(row.path)`; the write rejects a record whose
    /// path, hash, revision or stable binding disagrees with the row or the
    /// connection. Absence of a row is never a deletion: an agreed Hub
    /// deletion is a row whose record carries the agreed-deleted state, while
    /// a never-uploaded path has no row at all.
    pub async fn insert_path_agreement(
        &self,
        row: PathAgreementRow,
    ) -> Result<PathAgreementWorkRow, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.insert_path_agreement(account, &row))
            .await
    }

    /// CAS-updates one mirror row to a new record state. `expected_revision`
    /// is the locally stored revision the update is based on; a stale or
    /// absent row is rejected with `RevisionMismatch` (absent rows report
    /// actual 0). The exact path and the full stable binding (including the
    /// catalog root) must match the stored record, and the shared record
    /// revision only moves forward — a stale or regressing record is refused
    /// (`InvalidState`). Remote validator and staging evidence may move
    /// without a record change; a byte-identical replay rewrites nothing.
    pub async fn update_path_agreement(
        &self,
        row: PathAgreementRow,
        expected_revision: u64,
    ) -> Result<PathAgreementWorkRow, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.update_path_agreement(account, &row, expected_revision))
            .await
    }

    /// CAS-updates only the local projection of `pending.manual_action` at
    /// the current shared revision. The exact path, binding, pending
    /// transition and every other record field must match the stored record;
    /// shared-record writes continue to use [`Self::update_path_agreement`].
    pub async fn project_path_agreement_manual_action(
        &self,
        row: PathAgreementRow,
        expected_revision: u64,
    ) -> Result<PathAgreementWorkRow, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.project_path_agreement_manual_action(account, &row, expected_revision)
            })
            .await
    }

    /// The mirror row of one exact path, if this device has one. A missing
    /// row is never read as a deletion (see [`Self::insert_path_agreement`]).
    pub async fn path_agreement(
        &self,
        connection_id: ConnectionId,
        path: OrdinaryPath,
    ) -> Result<Option<PathAgreementWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.path_agreement(account, connection_id, &path))
            .await
    }

    /// One connection's mirror rows in the stable `path_hash` keyset order.
    /// `after` is a pure ordered position (the last hash of the previous
    /// page), `limit` is 1..=200, and a short page ends the listing.
    pub async fn list_path_agreements(
        &self,
        connection_id: ConnectionId,
        after: Option<Sha256Digest>,
        limit: u32,
    ) -> Result<Vec<PathAgreementWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_path_agreements(account, connection_id, after, limit))
            .await
    }

    /// The mirror rows whose record still carries an unfinished pending
    /// transition (with its durable operation identity), oldest first — the
    /// pending-only health/scheduling view. These paths never report up to
    /// date until their transition settles.
    pub async fn list_pending_path_agreements(
        &self,
        connection_id: ConnectionId,
        limit: u32,
    ) -> Result<Vec<PathAgreementWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_pending_path_agreements(account, connection_id, limit))
            .await
    }

    /// The oldest pending transitions that carry an exact user manual action.
    /// Filtering, `(created_at_ms, path_hash)` ordering and the bound all run
    /// in SQLite, so status projection never walks settled or automatic rows.
    pub async fn list_pending_manual_path_agreements(
        &self,
        connection_id: ConnectionId,
        limit: u32,
    ) -> Result<Vec<PathAgreementWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_pending_manual_path_agreements(account, connection_id, limit))
            .await
    }

    /// Reads the manual page and allocates its observation revision in the
    /// same worker job. Delaying delivery of this reply cannot reorder the
    /// observation behind a later database read.
    pub async fn observed_pending_manual_path_agreements(
        &self,
        connection_id: ConnectionId,
        limit: u32,
    ) -> Result<(Vec<PathAgreementWorkRow>, u64), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                let rows = db.list_pending_manual_path_agreements(account, connection_id, limit)?;
                let revision = crate::worker::next_status_observation_revision();
                Ok((rows, revision))
            })
            .await
    }

    // ---- probe created-key journal ------------------------------

    /// Reserves the exact key a probe run may create, before any external
    /// create effect.
    pub async fn reserve_probe_key(
        &self,
        record: ProbeKeyRecord,
    ) -> Result<ProbeKeyRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.reserve_probe_key(account, &record))
            .await
    }

    pub async fn set_probe_key_state(
        &self,
        connection_id: ConnectionId,
        run_id: GenerationId,
        key: String,
        state: ProbeKeyState,
    ) -> Result<ProbeKeyRecord, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_probe_key_state(account, connection_id, run_id, &key, state))
            .await
    }

    pub async fn probe_key(
        &self,
        connection_id: ConnectionId,
        run_id: GenerationId,
        key: String,
    ) -> Result<Option<ProbeKeyRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.probe_key(account, connection_id, run_id, &key))
            .await
    }

    /// Every key reserved by exactly this run.
    pub async fn probe_keys(
        &self,
        connection_id: ConnectionId,
        run_id: GenerationId,
    ) -> Result<Vec<ProbeKeyRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.probe_keys(account, connection_id, run_id))
            .await
    }

    /// The exact confirmed-created keys of this run: the only deletable set.
    pub async fn probe_cleanup_candidates(
        &self,
        connection_id: ConnectionId,
        run_id: GenerationId,
    ) -> Result<Vec<ProbeKeyRecord>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.probe_cleanup_candidates(account, connection_id, run_id))
            .await
    }

    // ---- settings and retention ---------------------------------

    /// Writes account settings only while the caller's activation admission is
    /// current inside the primary worker. `Ok(None)` means no durable mutation.
    pub async fn set_settings_if<F>(
        &self,
        scope_id: String,
        value: serde_json::Value,
        expected_revision: Option<u64>,
        admitted: F,
    ) -> Result<Option<SettingsRow>, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.set_settings_if(account, &scope_id, &value, expected_revision, admitted)
            })
            .await
    }

    /// A guarded, CAS'd settings write whose revision comparison happens in
    /// the SQL write itself; `Committed` carries the write's own revision.
    pub async fn write_settings_cas<F>(
        &self,
        scope_id: String,
        value: serde_json::Value,
        expected_revision: Option<u64>,
        admitted: F,
    ) -> Result<SettingsWrite, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.write_settings_cas(account, &scope_id, &value, expected_revision, admitted)
            })
            .await
    }

    /// One-SQL membership/disposition snapshot: the durable row and the
    /// explicit-disconnect marker (set **or** pending compensation) in a
    /// single statement.
    pub async fn member_disposition_snapshot(
        &self,
        connection_id: ConnectionId,
    ) -> Result<MemberDispositionSnapshot, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.member_disposition_snapshot(account, connection_id))
            .await
    }

    /// Commits the resume pause intent only while the connection row exists
    /// and its disconnect marker is clear — checked in the same worker
    /// transaction as the write, so no interleaving Disconnect or unlink can
    /// leave a wrong durable intent or an orphan setting.
    pub async fn commit_resume_intent_if_member<F>(
        &self,
        connection_id: ConnectionId,
        admitted: F,
    ) -> Result<PauseCommit, StateError>
    where
        F: FnOnce() -> bool + Send + 'static,
    {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.commit_resume_intent_if_member(account, connection_id, admitted))
            .await
    }

    pub async fn set_settings(
        &self,
        scope_id: String,
        value: serde_json::Value,
        expected_revision: Option<u64>,
    ) -> Result<SettingsRow, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.set_settings(Some(account), &scope_id, &value, expected_revision))
            .await
    }

    pub async fn settings(&self, scope_id: String) -> Result<Option<SettingsRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.settings(Some(account), &scope_id))
            .await
    }

    /// Read-only retained reference accounting; no deletion method exists.
    pub async fn retention_snapshot(
        &self,
        connection_id: ConnectionId,
    ) -> Result<RetentionSnapshot, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.retention_snapshot(account, connection_id))
            .await
    }

    /// Unfinished outbox work with its durable creation timestamps, ordered
    /// oldest first (activity projection input). Keyset paging: `after` is a
    /// pure ordered position (a `(created_at_ms, work UUID)` tuple, not a row
    /// anchor); sentinel `nil`/`max` UUID positions are valid input. The query
    /// returns at most `limit + 1` rows so the caller can detect overflow and
    /// own page truncation/next cursor. `limit` is 1..=200.
    pub async fn list_outbox_rows(
        &self,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> Result<Vec<OutboxWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_outbox_rows(account, connection_id, after, limit))
            .await
    }

    /// Unfinished journaled local actions with their durable creation
    /// timestamps, ordered oldest first (see [`Self::list_outbox_rows`] on
    /// paging and the `limit + 1` overflow probe).
    pub async fn list_action_rows(
        &self,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> Result<Vec<ActionWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_action_rows(account, connection_id, after, limit))
            .await
    }

    /// Transfer journal rows still unfinished, with their durable creation
    /// timestamps, ordered oldest first (see [`Self::list_outbox_rows`] on
    /// paging and the `limit + 1` overflow probe).
    pub async fn list_transfer_rows(
        &self,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> Result<Vec<TransferWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.list_transfer_rows(account, connection_id, after, limit))
            .await
    }

    /// The activity projection's projectable transfer window (see the store
    /// layer): [`Self::list_transfer_rows`] minus the upload rows whose
    /// operation still has an unfinished outbox entry — those project with
    /// their entry, never as companion rows — with the exclusion applied
    /// **before** the `limit + 1` probe. Orphan rows and rows whose operation
    /// already finished are real leftover work and stay. `until` is the
    /// caller's inclusive upper bound (the merged page boundary its other
    /// sources prove), capping the scan at the page instead of the whole
    /// excluded companion suffix.
    pub async fn list_projectable_transfer_rows(
        &self,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        until: Option<WorkPageCursor>,
        limit: u32,
    ) -> Result<Vec<TransferWorkRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.list_projectable_transfer_rows(account, connection_id, after, until, limit)
            })
            .await
    }

    /// Records the real failure classification and text captured at a failure
    /// site. Callers record the new failure after any retry transition, which
    /// clears stale failures; never store signed URLs, tokens or payloads.
    pub async fn record_work_error(
        &self,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
        error_code: String,
        error_detail: String,
    ) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| {
                db.record_work_error(
                    account,
                    connection_id,
                    kind,
                    work_id,
                    &error_code,
                    &error_detail,
                )
            })
            .await
    }

    /// Explicitly clears one recorded work failure. Durable state advances
    /// (`transition_outbox`, `complete_outbox`, `set_local_action_state`,
    /// `update_transfer`) clear it transactionally on their own.
    pub async fn clear_work_error(
        &self,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
    ) -> Result<(), StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.clear_work_error(account, connection_id, kind, work_id))
            .await
    }

    /// The recorded failure of one work item, if it is currently failed. A
    /// bounded point lookup: projection resolves errors only for the rows on
    /// its current page, never the whole error table.
    pub async fn work_error(
        &self,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
    ) -> Result<Option<WorkErrorRow>, StateError> {
        let (account, queue) = (self.account, self.queue.clone());
        queue
            .call(move |db| db.work_error(account, connection_id, kind, work_id))
            .await
    }
}

// Convenience constructors used by tests and callers.
impl ProbeKeyRecord {
    pub fn reserved(
        run_id: GenerationId,
        connection_id: ConnectionId,
        setup_id: Option<SetupId>,
        key: String,
    ) -> Self {
        Self {
            run_id,
            connection_id,
            setup_id,
            key,
            state: ProbeKeyState::Reserved,
        }
    }
}

impl OutboxEntry {
    /// A new durable intent, starting at `Observed`.
    pub fn observed(
        connection_id: ConnectionId,
        operation_id: OperationId,
        item_id: Option<ItemId>,
        observed_generation: u64,
        intent_json: serde_json::Value,
    ) -> Self {
        Self {
            connection_id,
            operation_id,
            item_id,
            base_commit: None,
            base_json: None,
            observed_generation,
            intent_json,
            state: OutboxState::Observed,
            snapshot_id: None,
            object_ref: None,
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: RetryClass::None,
            next_attempt_at_ms: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::ids::WorkspaceId;
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, DriveBinding, Namespace, OwnerId, OwnerKind,
        RemotePrefix,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[tokio::test]
    async fn activation_change_after_enqueue_prevents_registry_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(
            StateStore::open(crate::StatePaths::new(directory.path().to_path_buf()))
                .await
                .unwrap(),
        );
        let account = AccountKey::from_subject("https://huggingface.co", "queued-activation");
        state
            .record_account(AccountRecord {
                account_key: account,
                issuer: "https://huggingface.co".to_owned(),
                subject: "queued-activation".to_owned(),
                namespace: "test-user".to_owned(),
                credential_ref: CredentialRef("oauth.cred".to_owned()),
                auth_epoch: 1,
                status: AccountStatus::Active,
            })
            .await
            .unwrap();
        let reservation = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: account,
                binding: DriveBinding {
                    account_key: account,
                    workspace_id: WorkspaceId::new(),
                    bucket: BucketBinding {
                        bucket_id: BucketId::new("queued-activation-bucket".to_owned()).unwrap(),
                        bucket_name: BucketName::new("queued-activation".to_owned()).unwrap(),
                        owner_id: OwnerId::new("queued-activation-owner".to_owned()).unwrap(),
                        owner_kind: OwnerKind::Personal,
                        owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
                    },
                    prefix: RemotePrefix::workspace(),
                },
                initialize: false,
            })
            .await
            .unwrap();
        let preview_id = SetupId::new();
        let root = directory.path().join("root");
        state
            .attach_setup_preview(
                reservation.setup_id,
                serde_json::json!({"preview_id": preview_id.to_string()}),
                root.clone(),
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();

        // Hold the worker with the mutation queued behind it, then model the
        // activation revision changing before the worker is released.
        let queue = state.queue();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let blocker_queue = queue.clone();
        let blocker = tokio::spawn(async move {
            blocker_queue
                .call(move |_| {
                    let _ = reached_tx.send(());
                    release_rx.recv().unwrap();
                    Ok(())
                })
                .await
        });
        reached_rx.await.unwrap();
        let admitted = Arc::new(AtomicBool::new(true));
        let finalize_admitted = admitted.clone();
        let finalize_state = state.clone();
        let finalize_root = root.clone();
        let finalize = tokio::spawn(async move {
            finalize_state
                .finalize_setup_preview(
                    reservation.setup_id,
                    preview_id,
                    finalize_root,
                    ConnectionMode::ReadOnly,
                    0,
                    move || finalize_admitted.load(Ordering::Acquire),
                )
                .await
        });
        while queue.capacity() == crate::worker::QUEUE_BOUND {
            tokio::task::yield_now().await;
        }
        admitted.store(false, Ordering::Release);
        release_tx.send(()).unwrap();

        assert!(finalize.await.unwrap().unwrap().is_none());
        blocker.await.unwrap().unwrap();
        let account_store = state.open_account(account).await.unwrap();
        assert!(
            account_store
                .get_connection(reservation.connection_id)
                .await
                .unwrap()
                .is_none(),
            "the displaced request changes no account connection"
        );
        assert_eq!(
            state
                .get_setup(reservation.setup_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            SetupStatus::Active
        );
        drop(account_store);
        drop(queue);
        Arc::try_unwrap(state).ok().unwrap().close().await.unwrap();
    }

    #[tokio::test]
    async fn canceled_runtime_mutation_waiter_cannot_release_queued_write_permit() {
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(crate::StatePaths::new(directory.path().to_path_buf()))
            .await
            .unwrap();
        let queue = state.queue();

        // Keep the writer queued, then cancel only its async waiter. The job
        // itself must later acquire and retain the write permit in the worker.
        let (blocker_reached_tx, blocker_reached_rx) = tokio::sync::oneshot::channel();
        let (release_blocker_tx, release_blocker_rx) = std::sync::mpsc::channel();
        let blocker_queue = queue.clone();
        let blocker = tokio::spawn(async move {
            blocker_queue
                .call(move |_| {
                    let _ = blocker_reached_tx.send(());
                    release_blocker_rx.recv().unwrap();
                    Ok(())
                })
                .await
        });
        blocker_reached_rx.await.unwrap();
        let (write_entered_tx, write_entered_rx) = tokio::sync::oneshot::channel();
        let (finish_write_tx, finish_write_rx) = std::sync::mpsc::channel();
        let writer_queue = queue.clone();
        let writer = tokio::spawn(async move {
            writer_queue
                .call_runtime_release(move |_| {
                    let _ = write_entered_tx.send(());
                    finish_write_rx.recv().unwrap();
                    Ok(())
                })
                .await
        });
        while queue.capacity() == crate::worker::QUEUE_BOUND {
            tokio::task::yield_now().await;
        }
        writer.abort();
        assert!(writer.await.unwrap_err().is_cancelled());
        release_blocker_tx.send(()).unwrap();
        write_entered_rx.await.unwrap();

        // Polling is deterministic: the worker has announced that it is inside
        // the mutation. A read permit must remain unavailable until that job
        // releases the guard, even though its original waiter was cancelled.
        let mut read = Box::pin(acquire_runtime_release_permit());
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        assert!(Future::poll(read.as_mut(), &mut context).is_pending());
        finish_write_tx.send(()).unwrap();
        let permit = read.await;
        drop(permit);

        blocker.await.unwrap().unwrap();
        drop(queue);
        state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ordered_observations_return_setup_and_paired_counts() {
        let directory = tempfile::tempdir().unwrap();
        let state = StateStore::open(crate::StatePaths::new(directory.path().to_path_buf()))
            .await
            .unwrap();
        let account = AccountKey::from_subject("https://huggingface.co", "ordered-observations");
        state
            .record_account(AccountRecord {
                account_key: account,
                issuer: "https://huggingface.co".to_owned(),
                subject: "ordered-observations".to_owned(),
                namespace: "test-user".to_owned(),
                credential_ref: CredentialRef("oauth.cred".to_owned()),
                auth_epoch: 1,
                status: AccountStatus::Active,
            })
            .await
            .unwrap();
        let reservation = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: account,
                binding: DriveBinding {
                    account_key: account,
                    workspace_id: WorkspaceId::new(),
                    bucket: BucketBinding {
                        bucket_id: BucketId::new("ordered-observations-bucket".to_owned()).unwrap(),
                        bucket_name: BucketName::new("ordered-observations".to_owned()).unwrap(),
                        owner_id: OwnerId::new("ordered-observations-owner".to_owned()).unwrap(),
                        owner_kind: OwnerKind::Personal,
                        owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
                    },
                    prefix: RemotePrefix::workspace(),
                },
                initialize: false,
            })
            .await
            .unwrap();
        let root = directory.path().join("root");
        state
            .attach_setup_preview(
                reservation.setup_id,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "visibility": "private",
                }),
                root.clone(),
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        state.finalize_setup(reservation.setup_id).await.unwrap();
        let account_store = state.open_account(account).await.unwrap();

        let (setup, setup_revision) = state
            .observed_setup_by_connection(reservation.connection_id)
            .await
            .unwrap();
        assert_eq!(
            setup.unwrap().preview_json.unwrap()["visibility"],
            "private"
        );
        let (work, storage, counts_revision) = account_store
            .observed_aggregate_counts(reservation.connection_id)
            .await
            .unwrap();
        assert_eq!(work, ConnectionWorkCounts::default());
        assert_eq!(storage, ConnectionStorageCounts::default());
        assert!(counts_revision > setup_revision);

        state
            .attach_setup_preview(
                reservation.setup_id,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "visibility": "public",
                }),
                root,
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        let (setup, latest_revision) = state
            .observed_setup_by_connection(reservation.connection_id)
            .await
            .unwrap();
        assert_eq!(setup.unwrap().preview_json.unwrap()["visibility"], "public");
        assert!(latest_revision > counts_revision);

        // Cold targeted and full status projections use independent workers.
        // Hold their shared account reader, poll both into the FIFO wait order,
        // then release: read-and-stamp order must match observation order.
        let cold_state = StateStore::open(crate::StatePaths::new(directory.path().to_path_buf()))
            .await
            .unwrap();
        let cold_account = cold_state.open_account(account).await.unwrap();
        let (targeted_revision, full_revision) = {
            let reader = crate::worker::aggregate_reader(account);
            let permit = reader.lock_owned().await;
            let targeted = account_store.observed_aggregate_counts(reservation.connection_id);
            tokio::pin!(targeted);
            let full = cold_account.observed_aggregate_counts(reservation.connection_id);
            tokio::pin!(full);
            let waker = std::task::Waker::noop();
            let mut context = std::task::Context::from_waker(waker);
            assert!(Future::poll(targeted.as_mut(), &mut context).is_pending());
            assert!(Future::poll(full.as_mut(), &mut context).is_pending());
            drop(permit);
            let (targeted, full) = tokio::join!(targeted, full);
            (targeted.unwrap().2, full.unwrap().2)
            // Both pinned futures are dropped here, before either account.
        };
        assert!(targeted_revision < full_revision);
        drop(cold_account);
        cold_state.close().await.unwrap();

        drop(account_store);
        state.close().await.unwrap();
    }
}
