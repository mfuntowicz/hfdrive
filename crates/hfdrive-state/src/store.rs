//! Synchronous persistence operations over the control and account databases.
//!
//! Every method runs on the dedicated database worker thread and performs no
//! network or filesystem awaits: only SQLite statements and in-memory work.
//! Multi-statement changes use short transactions; nothing spans both
//! databases atomically — cross-database changes are journaled and reconciled.
//!
//! Account-scoped methods take the `AccountKey` explicitly so the database the
//! caller means is never inferred from mutable selection state.

use crate::convert as c;
use crate::error::StateError;
use crate::model::*;
use crate::schema::{self, DatabaseKind};
use crate::sql as s;
use hfdrive_core::ids::{
    AccountKey, ActionId, CommitId, ConflictId, ConnectionId, GenerationId, ItemId, OperationId,
    SetupId, SnapshotId, TransferId, VersionId,
};
use hfdrive_core::storage::{OrdinaryPath, Sha256Digest};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

pub(crate) type SResult<T> = Result<T, StateError>;

pub(crate) struct ProbedSetupPreview {
    pub(crate) preview_id: SetupId,
    pub(crate) root_path: PathBuf,
    pub(crate) mode: ConnectionMode,
    pub(crate) evidence_generation: u64,
    pub(crate) credential: CredentialRef,
}

pub(crate) struct TransferUpdate<'a> {
    pub(crate) state: TransferState,
    pub(crate) logical_bytes: u64,
    pub(crate) wire_bytes: u64,
    pub(crate) sdk_resume_json: Option<&'a serde_json::Value>,
}

const SETUP_COLUMNS: &str = "setup_id, connection_id, operation_id, account_key, binding_json, initialize, bucket_creation_operation_id, \
     request_fingerprint, phase, status, created_resources_json, preview_json, root_path, mode, \
     credential_ref, probe_evidence_json, failure_reason, evidence_generation, account_committed, control_committed";

const ACCOUNT_CONNECTION_COLUMNS: &str = "connection_id, account_key, workspace_id, owner_kind, owner_id, \
     owner_namespace, bucket_id, bucket_name, prefix, root_path, volume_guid, volume_serial, sync_root_id, \
     oauth_ref, s3_ref, schema_version, mode, config_json";

const OUTBOX_COLUMNS: &str = "connection_id, operation_id, item_id, base_commit, base_json, observed_generation, \
     intent_json, state, snapshot_id, object_ref_json, candidate_commit, candidate_head_json, expected_etag, \
     retry_class, next_attempt_at_ms";

const OPERATION_COLUMNS: &str = "operation_id, kind, request_digest, effect_class, state, account_key, \
     connection_id, result_json, error_code, bucket_creation_operation_id";

const LOCAL_ACTION_COLUMNS: &str = "connection_id, action_id, item_id, kind, expected_file_id, expected_generation, \
     expected_usn, old_version, new_version, source_path, target_path, recovery_path, state";

const ITEM_COLUMNS: &str = "connection_id, item_id, parent_id, name, name_key, kind, revision, content_version_id, \
     deleted, metadata_json";

const PATH_AGREEMENT_COLUMNS: &str =
    "connection_id, path_hash, path, record_json, revision, remote_etag, staging_json";

/// Volume/journal identity recorded before anything has been observed for a
/// connection. It is bookkeeping, not evidence: `begin_scan` replaces it with
/// the observed pair when a scan actually starts, and until then the
/// connection holds no scan evidence.
const UNOBSERVED_VOLUME_ID: &str = "unobserved-volume";
const UNOBSERVED_JOURNAL_ID: &str = "unobserved-journal";

/// The worker-owned database context: the control database plus lazily opened
/// account databases, all on this one thread.
pub(crate) struct Db {
    pub(crate) paths: crate::StatePaths,
    pub(crate) control: Connection,
    accounts: BTreeMap<AccountKey, Connection>,
    /// Test seam: fail the very next transfer-journal write. The
    /// failed-checkpoint handoff tests arm this at the moment a session
    /// parks, so the failure lands on the exact checkpoint write instead of
    /// somewhere in a polling window.
    fail_next_transfer_write: std::sync::atomic::AtomicBool,
    /// Test seam: the next transfer-journal write that carries a crossed
    /// ingestion checkpoint fails; capture evidence and live progress
    /// persists land normally. One-shot.
    fail_next_ingested_checkpoint_write: std::sync::atomic::AtomicBool,
}

impl Db {
    pub(crate) fn open(paths: crate::StatePaths) -> SResult<Self> {
        let control = schema::open_database(&paths.control_database(), DatabaseKind::Control)?;
        Ok(Self {
            paths,
            control,
            accounts: BTreeMap::new(),
            fail_next_transfer_write: std::sync::atomic::AtomicBool::new(false),
            fail_next_ingested_checkpoint_write: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn account_conn(&mut self, account: AccountKey) -> SResult<&Connection> {
        if !self.accounts.contains_key(&account) {
            let paths = self.paths.account(account);
            let conn = schema::open_database(&paths.database(), DatabaseKind::Account)?;
            self.accounts.insert(account, conn);
        }
        Ok(self.accounts.get(&account).expect("just opened"))
    }

    pub(crate) fn checkpoint(&mut self) -> SResult<()> {
        for conn in self.accounts.values() {
            schema::checkpoint(conn)?;
        }
        schema::checkpoint(&self.control)
    }

    // ---------------------------------------------------------------
    // Accounts and selection (control database)
    // ---------------------------------------------------------------

    pub(crate) fn record_account(&mut self, record: &AccountRecord) -> SResult<()> {
        let now = schema::checked_i64(schema::now_ms())?;
        self.control.execute(
            "INSERT INTO accounts (account_key, issuer, subject, namespace, credential_ref, auth_epoch, status, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(account_key) DO UPDATE SET
               issuer = excluded.issuer, subject = excluded.subject, namespace = excluded.namespace,
               credential_ref = excluded.credential_ref, auth_epoch = excluded.auth_epoch,
               status = excluded.status, updated_at_ms = excluded.updated_at_ms",
            params![
                record.account_key.as_bytes().as_slice(),
                record.issuer,
                record.subject,
                record.namespace,
                record.credential_ref.0,
                schema::checked_i64(record.auth_epoch)?,
                s::account_status_text(record.status),
                now,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn get_account(&mut self, account: AccountKey) -> SResult<Option<AccountRecord>> {
        query_optional(
            &self.control,
            "SELECT account_key, issuer, subject, namespace, credential_ref, auth_epoch, status
             FROM accounts WHERE account_key = ?1",
            params![account.as_bytes().as_slice()],
            s::read_account,
        )
    }

    pub(crate) fn list_accounts(&mut self) -> SResult<Vec<AccountRecord>> {
        query_many(
            &self.control,
            "SELECT account_key, issuer, subject, namespace, credential_ref, auth_epoch, status
             FROM accounts ORDER BY account_key",
            [],
            s::read_account,
        )
    }

    pub(crate) fn set_account_status(
        &mut self,
        account: AccountKey,
        status: AccountStatus,
    ) -> SResult<()> {
        let changed = self.control.execute(
            "UPDATE accounts SET status = ?2, updated_at_ms = ?3 WHERE account_key = ?1",
            params![
                account.as_bytes().as_slice(),
                s::account_status_text(status),
                schema::checked_i64(schema::now_ms())?,
            ],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownAccount(account));
        }
        Ok(())
    }

    pub(crate) fn selected_account(&mut self) -> SResult<Option<AccountKey>> {
        query_optional(
            &self.control,
            "SELECT account_key FROM selected_account WHERE slot = 1",
            [],
            |row| c::account_key(row.get_ref(0)?),
        )
    }

    pub(crate) fn select_account(&mut self, account: AccountKey) -> SResult<()> {
        if self.get_account(account)?.is_none() {
            return Err(StateError::UnknownAccount(account));
        }
        self.control.execute(
            "INSERT INTO selected_account (slot, account_key, selected_at_ms) VALUES (1, ?1, ?2)
             ON CONFLICT(slot) DO UPDATE SET account_key = excluded.account_key, selected_at_ms = excluded.selected_at_ms",
            params![account.as_bytes().as_slice(), schema::checked_i64(schema::now_ms())?],
        )?;
        Ok(())
    }

    pub(crate) fn clear_selected_account(&mut self) -> SResult<()> {
        self.control
            .execute("DELETE FROM selected_account WHERE slot = 1", [])?;
        Ok(())
    }

    // ---------------------------------------------------------------
    // Operation ledger (control database)
    // ---------------------------------------------------------------

    pub(crate) fn begin_operation(
        &mut self,
        request: &BeginOperationRequest,
    ) -> SResult<BeginOutcome> {
        let digest = request_digest(&request.kind, &request.request);
        if let Some(record) = self.get_operation(request.operation_id)? {
            if record.request_digest != digest {
                return Err(StateError::OperationConflict {
                    operation_id: request.operation_id,
                });
            }
            return match record.state {
                // Answer from the persisted record; nothing is re-executed.
                OperationState::Committed | OperationState::Pending => {
                    Ok(BeginOutcome::Replayed(record))
                }
                OperationState::ExternalPending
                | OperationState::Failed
                | OperationState::Abandoned => Err(StateError::OperationNotReplayable {
                    operation_id: request.operation_id,
                    state: record.state,
                }),
            };
        }
        let now = schema::checked_i64(schema::now_ms())?;
        self.control.execute(
            "INSERT INTO operation_ledger
               (operation_id, kind, request_digest, effect_class, state, account_key, connection_id, bucket_creation_operation_id, result_json, error_code, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?7, NULL, NULL, ?8, ?8)",
            params![
                request.operation_id.as_bytes().as_slice(),
                request.kind,
                digest.as_bytes().as_slice(),
                s::effect_class_text(request.effect_class),
                request.account_key.map(|k| k.as_bytes().to_vec()),
                request.connection_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                request.bucket_creation_operation_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                now,
            ],
        )?;
        Ok(BeginOutcome::Fresh(
            self.get_operation(request.operation_id)?
                .expect("just inserted"),
        ))
    }

    pub(crate) fn get_operation(
        &mut self,
        operation_id: OperationId,
    ) -> SResult<Option<OperationRecord>> {
        query_optional(
            &self.control,
            &format!("SELECT {OPERATION_COLUMNS} FROM operation_ledger WHERE operation_id = ?1"),
            params![operation_id.as_bytes().as_slice()],
            s::read_operation,
        )
    }

    fn set_operation_state(
        &mut self,
        operation_id: OperationId,
        allowed_from: &[OperationState],
        to: OperationState,
        result_json: Option<&serde_json::Value>,
        error_code: Option<&str>,
    ) -> SResult<OperationRecord> {
        let record = self
            .get_operation(operation_id)?
            .ok_or_else(|| StateError::not_found("operation", operation_id))?;
        if !allowed_from.contains(&record.state) {
            return Err(StateError::OperationNotMutable {
                operation_id,
                state: record.state,
            });
        }
        let result_text = result_json
            .map(|value| c::to_json("result_json", value))
            .transpose()?;
        self.control.execute(
            "UPDATE operation_ledger SET state = ?2, result_json = ?3, error_code = ?4, updated_at_ms = ?5
             WHERE operation_id = ?1",
            params![
                operation_id.as_bytes().as_slice(),
                s::operation_state_text(to),
                result_text,
                error_code,
                schema::checked_i64(schema::now_ms())?,
            ],
        )?;
        self.get_operation(operation_id)?
            .ok_or_else(|| StateError::not_found("operation", operation_id))
    }

    pub(crate) fn mark_dispatched(
        &mut self,
        operation_id: OperationId,
    ) -> SResult<OperationRecord> {
        self.set_operation_state(
            operation_id,
            &[OperationState::Pending],
            OperationState::ExternalPending,
            None,
            None,
        )
    }

    pub(crate) fn finish_operation(
        &mut self,
        operation_id: OperationId,
        result: &serde_json::Value,
    ) -> SResult<OperationRecord> {
        self.set_operation_state(
            operation_id,
            &[OperationState::Pending, OperationState::ExternalPending],
            OperationState::Committed,
            Some(result),
            None,
        )
    }

    pub(crate) fn fail_operation(
        &mut self,
        operation_id: OperationId,
        error_code: &str,
    ) -> SResult<OperationRecord> {
        self.set_operation_state(
            operation_id,
            &[OperationState::Pending, OperationState::ExternalPending],
            OperationState::Failed,
            None,
            Some(error_code),
        )
    }

    pub(crate) fn abandon_operation(
        &mut self,
        operation_id: OperationId,
    ) -> SResult<OperationRecord> {
        // An uncertain external effect must be reconciled before abandonment;
        // cleanup must never silently drop a real remote change.
        self.set_operation_state(
            operation_id,
            &[OperationState::Pending, OperationState::Failed],
            OperationState::Abandoned,
            None,
            None,
        )
    }

    /// Resolves an interrupted operation after the caller recovered the truth
    /// about its external effect. Never automatic.
    pub(crate) fn reconcile_operation(
        &mut self,
        operation_id: OperationId,
        resolution: OperationResolution,
    ) -> SResult<OperationRecord> {
        match resolution {
            OperationResolution::EffectFound { result } => self.set_operation_state(
                operation_id,
                &[OperationState::ExternalPending, OperationState::Failed],
                OperationState::Committed,
                Some(&result),
                None,
            ),
            OperationResolution::EffectAbsentSafeToRetry => self.set_operation_state(
                operation_id,
                &[OperationState::ExternalPending, OperationState::Failed],
                OperationState::Pending,
                None,
                None,
            ),
            OperationResolution::ResumeVerified => self.set_operation_state(
                operation_id,
                &[OperationState::ExternalPending],
                OperationState::Pending,
                None,
                None,
            ),
            OperationResolution::GiveUp { reason } => {
                self.set_operation_state(
                    operation_id,
                    &[OperationState::ExternalPending, OperationState::Failed],
                    OperationState::Failed,
                    None,
                    Some(&reason),
                )?;
                self.set_operation_state(
                    operation_id,
                    &[OperationState::Failed],
                    OperationState::Abandoned,
                    None,
                    None,
                )
            }
        }
    }

    pub(crate) fn pending_external_operations(&mut self) -> SResult<Vec<OperationRecord>> {
        query_many(
            &self.control,
            &format!(
                "SELECT {OPERATION_COLUMNS} FROM operation_ledger WHERE state = 'external_pending' ORDER BY created_at_ms"
            ),
            [],
            s::read_operation,
        )
    }

    // ---------------------------------------------------------------
    // Setup journal. The account database is authoritative; the control
    // database keeps a mirror so a crash between the two commits can be
    // reconciled idempotently in either direction.
    // ---------------------------------------------------------------

    pub(crate) fn reserve_setup(&mut self, draft: &SetupDraft) -> SResult<SetupReservation> {
        if self.get_account(draft.account_key)?.is_none() {
            return Err(StateError::UnknownAccount(draft.account_key));
        }
        let fingerprint = setup_fingerprint(draft)?;
        let bucket_creation_operation_id = self
            .get_operation(draft.operation_id)?
            .and_then(|record| record.bucket_creation_operation_id);
        if let Some(record) = self.setup_by_operation(draft.operation_id)? {
            if record.request_fingerprint != fingerprint {
                return Err(StateError::OperationConflict {
                    operation_id: draft.operation_id,
                });
            }
            return Ok(SetupReservation::from(&record));
        }
        let setup_id = SetupId::new();
        let connection_id = ConnectionId::new();
        let now = schema::checked_i64(schema::now_ms())?;
        let binding_json = c::to_json("binding_json", &draft.binding)?;
        let created_empty = c::to_json("created_resources_json", &Vec::<CreatedResource>::new())?;
        {
            let account = self.account_conn(draft.account_key)?;
            account.execute(
                "INSERT INTO setup_intents
                   (setup_id, connection_id, operation_id, account_key, binding_json, initialize, bucket_creation_operation_id, request_fingerprint,
                    phase, status, created_resources_json, preview_json, root_path, mode, credential_ref,
                    probe_evidence_json, failure_reason, evidence_generation, account_committed, control_committed,
                    created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'reserved', 'active', ?9, NULL, NULL, NULL, NULL, NULL, NULL, 0, 1, 0, ?10, ?10)",
                params![
                    setup_id.as_bytes().as_slice(),
                    connection_id.as_bytes().as_slice(),
                    draft.operation_id.as_bytes().as_slice(),
                    draft.account_key.as_bytes().as_slice(),
                    binding_json,
                    i64::from(draft.initialize),
                    bucket_creation_operation_id.map(|id| *id.as_bytes()).map(|id| id.to_vec()),
                    fingerprint.as_bytes().as_slice(),
                    created_empty,
                    now,
                ],
            )?;
        }
        let mirror = SetupMirror {
            setup_id,
            connection_id,
            operation_id: draft.operation_id,
            account_key: draft.account_key,
            binding_json: c::to_json("binding_json", &draft.binding)?,
            initialize: draft.initialize,
            bucket_creation_operation_id,
            request_fingerprint: fingerprint,
            phase: SetupPhase::Reserved,
            status: SetupStatus::Active,
            created_resources_json: created_empty,
            preview_json: None,
            root_path: None,
            mode: None,
            credential_ref: None,
            probe_evidence_json: None,
            failure_reason: None,
            evidence_generation: 0,
            account_committed: true,
        };
        self.write_setup_control_mirror(&mirror)?;
        {
            let account = self.account_conn(draft.account_key)?;
            account.execute(
                "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
                params![setup_id.as_bytes().as_slice()],
            )?;
        }
        let record = self
            .get_setup(setup_id)?
            .ok_or_else(|| StateError::not_found("setup", setup_id))?;
        Ok(SetupReservation::from(&record))
    }

    fn write_setup_control_mirror(&mut self, row: &SetupMirror) -> SResult<()> {
        let now = schema::checked_i64(schema::now_ms())?;
        self.control.execute(
            "INSERT INTO setup_registry
               (setup_id, connection_id, operation_id, account_key, binding_json, initialize, bucket_creation_operation_id, request_fingerprint,
                phase, status, created_resources_json, preview_json, root_path, mode, credential_ref,
                probe_evidence_json, failure_reason, evidence_generation, account_committed, control_committed,
                created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, 1, ?20, ?20)
             ON CONFLICT(setup_id) DO UPDATE SET
               phase = excluded.phase, status = excluded.status,
               created_resources_json = excluded.created_resources_json,
               preview_json = excluded.preview_json, root_path = excluded.root_path, mode = excluded.mode,
               credential_ref = excluded.credential_ref, probe_evidence_json = excluded.probe_evidence_json,
               failure_reason = excluded.failure_reason, evidence_generation = excluded.evidence_generation,
               account_committed = excluded.account_committed, control_committed = 1,
               updated_at_ms = excluded.updated_at_ms",
            params![
                row.setup_id.as_bytes().as_slice(),
                row.connection_id.as_bytes().as_slice(),
                row.operation_id.as_bytes().as_slice(),
                row.account_key.as_bytes().as_slice(),
                row.binding_json,
                i64::from(row.initialize),
                row.bucket_creation_operation_id.as_ref().map(|id| id.as_bytes().as_slice()),
                row.request_fingerprint.as_bytes().as_slice(),
                s::phase_text(row.phase),
                s::setup_status_text(row.status),
                row.created_resources_json,
                row.preview_json,
                row.root_path,
                row.mode.map(s::mode_text),
                row.credential_ref,
                row.probe_evidence_json,
                row.failure_reason,
                schema::checked_i64(row.evidence_generation)?,
                i64::from(row.account_committed),
                now,
            ],
        )?;
        Ok(())
    }

    fn setup_mirror_of(record: &SetupRecord) -> SResult<SetupMirror> {
        Ok(SetupMirror {
            setup_id: record.setup_id,
            connection_id: record.connection_id,
            operation_id: record.operation_id,
            account_key: record.account_key,
            binding_json: c::to_json("binding_json", &record.binding)?,
            initialize: record.initialize,
            bucket_creation_operation_id: record.bucket_creation_operation_id,
            request_fingerprint: record.request_fingerprint,
            phase: record.phase,
            status: record.status,
            created_resources_json: c::to_json(
                "created_resources_json",
                &record.created_resources,
            )?,
            preview_json: record.preview_json.as_ref().map(|v| v.to_string()),
            root_path: record
                .root_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            mode: record.mode,
            credential_ref: record.credential_ref.as_ref().map(|r| r.0.clone()),
            probe_evidence_json: record.probe_evidence_json.as_ref().map(|v| v.to_string()),
            failure_reason: record.failure_reason.clone(),
            evidence_generation: record.evidence_generation,
            account_committed: record.account_committed,
        })
    }

    fn setup_by_operation(&mut self, operation_id: OperationId) -> SResult<Option<SetupRecord>> {
        for account in self.list_accounts()? {
            let found = {
                let conn = self.account_conn(account.account_key)?;
                query_optional(
                    conn,
                    &format!("SELECT {SETUP_COLUMNS} FROM setup_intents WHERE operation_id = ?1"),
                    params![operation_id.as_bytes().as_slice()],
                    s::read_setup,
                )?
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    pub(crate) fn get_setup(&mut self, setup_id: SetupId) -> SResult<Option<SetupRecord>> {
        for account in self.list_accounts()? {
            let found = {
                let conn = self.account_conn(account.account_key)?;
                query_optional(
                    conn,
                    &format!("SELECT {SETUP_COLUMNS} FROM setup_intents WHERE setup_id = ?1"),
                    params![setup_id.as_bytes().as_slice()],
                    s::read_setup,
                )?
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    pub(crate) fn get_setup_by_connection(
        &mut self,
        connection_id: ConnectionId,
    ) -> SResult<Option<SetupRecord>> {
        for account in self.list_accounts()? {
            let found = {
                let conn = self.account_conn(account.account_key)?;
                query_optional(
                    conn,
                    &format!("SELECT {SETUP_COLUMNS} FROM setup_intents WHERE connection_id = ?1"),
                    params![connection_id.as_bytes().as_slice()],
                    s::read_setup,
                )?
            };
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    pub(crate) fn list_setups(&mut self, account: Option<AccountKey>) -> SResult<Vec<SetupRecord>> {
        let accounts = match account {
            Some(key) => vec![
                self.get_account(key)?
                    .ok_or(StateError::UnknownAccount(key))?,
            ],
            None => self.list_accounts()?,
        };
        let mut out = Vec::new();
        for record in accounts {
            let conn = self.account_conn(record.account_key)?;
            out.extend(query_many(
                conn,
                &format!("SELECT {SETUP_COLUMNS} FROM setup_intents ORDER BY created_at_ms"),
                [],
                s::read_setup,
            )?);
        }
        Ok(out)
    }

    /// Applies a setup journal mutation to the account database (authoritative
    /// commit) and then mirrors it to the control database. A crash between the
    /// two commits is repaired by `reconcile_setup_commits`, never by replaying
    /// external effects.
    fn mutate_setup<F>(&mut self, setup_id: SetupId, mutate: F) -> SResult<SetupRecord>
    where
        F: FnOnce(&mut SetupRecord) -> SResult<()>,
    {
        self.mutate_setup_with_connection_config(setup_id, None, mutate)
    }

    /// Applies a setup journal mutation and, when supplied, its connection's
    /// visibility/config gate in ONE authoritative account transaction. Only
    /// after that transaction commits are the two control mirrors written.
    /// Clearing `control_committed` in the same transaction makes a crash
    /// before either mirror reconcilable; a previously completed mirror can
    /// never make the new authoritative pair look fully mirrored.
    fn mutate_setup_with_connection_config<F>(
        &mut self,
        setup_id: SetupId,
        connection_config: Option<(ConnectionId, serde_json::Value)>,
        mutate: F,
    ) -> SResult<SetupRecord>
    where
        F: FnOnce(&mut SetupRecord) -> SResult<()>,
    {
        let mut record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        mutate(&mut record)?;
        let connection_config = connection_config
            .map(|(connection, config)| {
                c::to_json("config_json", &config).map(|text| (connection, text))
            })
            .transpose()?;
        let now = schema::checked_i64(schema::now_ms())?;
        let account_key = record.account_key;
        {
            let account = self.account_conn(account_key)?;
            let tx = account.unchecked_transaction()?;
            let changed = tx.execute(
                "UPDATE setup_intents SET phase = ?2, status = ?3, created_resources_json = ?4, preview_json = ?5,
                        root_path = ?6, mode = ?7, credential_ref = ?8, probe_evidence_json = ?9, failure_reason = ?10,
                        evidence_generation = ?11, account_committed = 1, control_committed = 0, updated_at_ms = ?12
                 WHERE setup_id = ?1",
                params![
                    setup_id.as_bytes().as_slice(),
                    s::phase_text(record.phase),
                    s::setup_status_text(record.status),
                    c::to_json("created_resources_json", &record.created_resources)?,
                    record.preview_json.as_ref().map(|v| v.to_string()),
                    record.root_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    record.mode.map(s::mode_text),
                    record.credential_ref.as_ref().map(|r| r.0.clone()),
                    record.probe_evidence_json.as_ref().map(|v| v.to_string()),
                    record.failure_reason.clone(),
                    schema::checked_i64(record.evidence_generation)?,
                    now,
                ],
            )?;
            if changed == 0 {
                return Err(StateError::UnknownSetup(setup_id));
            }
            if let Some((connection, config)) = &connection_config {
                let changed = tx.execute(
                    "UPDATE connections SET config_json = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
                    params![connection.as_bytes().as_slice(), config, now],
                )?;
                if changed == 0 {
                    return Err(StateError::UnknownConnection(*connection));
                }
            }
            tx.commit()?;
        }
        let mirror = Self::setup_mirror_of(&record)?;
        self.write_setup_control_mirror(&mirror)?;
        if let Some((connection, config)) = &connection_config {
            self.control.execute(
                "UPDATE connections SET config_json = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
                params![connection.as_bytes().as_slice(), config, now],
            )?;
        }
        {
            let account = self.account_conn(account_key)?;
            account.execute(
                "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
                params![setup_id.as_bytes().as_slice()],
            )?;
        }
        record.control_committed = true;
        Ok(record)
    }

    pub(crate) fn advance_setup(
        &mut self,
        setup_id: SetupId,
        phase: SetupPhase,
    ) -> SResult<SetupRecord> {
        self.mutate_setup(setup_id, |record| {
            if record.status != SetupStatus::Active {
                return Err(StateError::invalid_state(
                    "setup",
                    setup_id,
                    "setup is not active",
                ));
            }
            if !record.phase.can_advance_to(phase) {
                return Err(StateError::IllegalSetupTransition {
                    from: record.phase,
                    to: phase,
                });
            }
            record.phase = phase;
            Ok(())
        })
    }

    /// Records an immutable setup credential reference. Supplying the first
    /// reference advances the credential fence in the already-reviewed document
    /// without discarding its preview ID or reviewed inputs: the desktop flow
    /// deliberately reviews before asking the user for supplemental secrets.
    /// Replacing an existing reference starts a new review instead.
    pub(crate) fn record_setup_credentials(
        &mut self,
        setup_id: SetupId,
        credential_ref: CredentialRef,
    ) -> SResult<SetupRecord> {
        self.mutate_setup(setup_id, |record| {
            if record.status != SetupStatus::Active {
                return Err(StateError::invalid_state(
                    "setup",
                    setup_id,
                    "setup is not active",
                ));
            }
            if record.credential_ref.as_ref() != Some(&credential_ref) {
                let first_credentials = record.credential_ref.is_none();
                record.probe_evidence_json = None;
                record.evidence_generation += 1;
                if first_credentials {
                    if let Some(preview) = record.preview_json.as_mut() {
                        preview["evidence_generation"] =
                            serde_json::Value::from(record.evidence_generation);
                        preview["credential_ref"] =
                            serde_json::Value::String(credential_ref.0.clone());
                    }
                } else {
                    let preserve_workspace = record.preview_json.as_ref().is_some_and(|preview| {
                        let established = preview
                            .get("established")
                            .and_then(serde_json::Value::as_bool)
                            .or_else(|| {
                                preview
                                    .get("enable")
                                    .and_then(serde_json::Value::as_bool)
                                    .map(|enable| !enable)
                            })
                            == Some(true);
                        let binding_identity_fixed = [
                            "binding_confirmed",
                            "binding_observed",
                            "binding_dispatched",
                        ]
                        .into_iter()
                        .any(|key| {
                            preview.get(key).and_then(serde_json::Value::as_bool) == Some(true)
                        });
                        established || binding_identity_fixed
                    });
                    if preserve_workspace {
                        let preview = record.preview_json.as_mut().expect("just checked");
                        // Invalidate only the established consent document's
                        // identity. Its workspace/root/binding facts remain
                        // durable against namespace loss or a replacement root.
                        preview["preview_id"] = serde_json::Value::Null;
                        preview["evidence_generation"] =
                            serde_json::Value::from(record.evidence_generation);
                        preview["credential_ref"] =
                            serde_json::Value::String(credential_ref.0.clone());
                    } else {
                        // Consent and remote review facts are invalidated with
                        // the replaced pair. The device-local probe run is not
                        // consent: its journaled fixtures still belong to this
                        // setup and the retry must reconcile that same run.
                        let probe_run_id = record
                            .preview_json
                            .as_ref()
                            .and_then(|preview| preview.get("probe_run_id"))
                            .cloned();
                        record.preview_json = probe_run_id.map(
                            |probe_run_id| serde_json::json!({ "probe_run_id": probe_run_id }),
                        );
                    }
                }
            }
            record.credential_ref = Some(credential_ref);
            if record.phase < SetupPhase::CredentialsRecorded {
                record.phase = SetupPhase::CredentialsRecorded;
            }
            Ok(())
        })
    }

    /// Stages a replacement pair on an already-connected drive. This changes
    /// neither the active credential reference nor any root/registration fact:
    /// `repair_storage` must still verify the candidate and run its fresh
    /// probe before the guarded connection commit adopts it.
    pub(crate) fn stage_storage_repair_credentials(
        &mut self,
        setup_id: SetupId,
        operation_id: OperationId,
        credential_ref: CredentialRef,
    ) -> SResult<SetupRecord> {
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if record.status != SetupStatus::Connected {
            return Err(StateError::invalid_state(
                "setup",
                setup_id,
                "repair credential staging requires a connected setup",
            ));
        }
        // Pending repair input is device/account state, not review evidence.
        // Connected previews may be replaced or invalidated without erasing it.
        self.set_settings(
            Some(record.account_key),
            &pending_repair_scope(setup_id),
            &serde_json::json!({
                "operation_id": operation_id.to_string(),
                "credential_ref": credential_ref.0,
            }),
            None,
        )?;
        Ok(record)
    }

    pub(crate) fn pending_storage_repair_credentials(
        &mut self,
        setup_id: SetupId,
    ) -> SResult<Option<(OperationId, CredentialRef)>> {
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        let Some(row) = self.settings(Some(record.account_key), &pending_repair_scope(setup_id))?
        else {
            return Ok(None);
        };
        let operation = row
            .value_json
            .get("operation_id")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| value.parse::<OperationId>().ok());
        let credential = row
            .value_json
            .get("credential_ref")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty());
        match (operation, credential) {
            (Some(operation), Some(credential)) => {
                Ok(Some((operation, CredentialRef(credential.to_owned()))))
            }
            _ => Err(StateError::invalid_state(
                "setup",
                setup_id,
                "pending repair credential evidence is malformed",
            )),
        }
    }

    pub(crate) fn record_probe_evidence(
        &mut self,
        setup_id: SetupId,
        evidence: serde_json::Value,
    ) -> SResult<SetupRecord> {
        self.mutate_setup(setup_id, |record| {
            if record.status != SetupStatus::Active {
                return Err(StateError::invalid_state(
                    "setup",
                    setup_id,
                    "setup is not active",
                ));
            }
            record.probe_evidence_json = Some(evidence);
            if record.phase < SetupPhase::Probed {
                record.phase = SetupPhase::Probed;
            }
            Ok(())
        })
    }

    /// Persists a post-consent probe only while the exact credential reference
    /// and generation it used are still current. A denied replacement that
    /// arrives while the old probe is in flight therefore cannot inherit its
    /// successful evidence.
    pub(crate) fn record_probe_evidence_for(
        &mut self,
        setup_id: SetupId,
        evidence_generation: u64,
        credential_ref: CredentialRef,
        evidence: serde_json::Value,
    ) -> SResult<Option<SetupRecord>> {
        let current = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if current.evidence_generation != evidence_generation
            || current.credential_ref.as_ref() != Some(&credential_ref)
        {
            return Ok(None);
        }
        self.record_probe_evidence(setup_id, evidence).map(Some)
    }

    /// Commits one successful storage repair in a single account transaction:
    /// the connected connection's supplemental credential reference moves to
    /// the staged record and the fresh capability evidence lands on its setup
    /// journal. The reference update is guarded by the previously observed
    /// value, so a concurrent credential commit loses the race and changes
    /// nothing (`Ok(None)`). Root, workspace, mode, durable work, local
    /// observations and scan evidence are never touched, and the source of a
    /// repair is never modified. The control mirror follows as separate
    /// commits, exactly like every other setup journal mutation.
    pub(crate) fn commit_storage_repair(
        &mut self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
    ) -> SResult<Option<SetupRecord>> {
        self.commit_storage_repair_if(
            connection_id,
            expected_ref,
            credential_ref,
            probe_evidence,
            || true,
        )
    }

    /// Checks account activation admission in this worker job, immediately
    /// before the first durable mutation. `Ok(None)` covers either a lost
    /// activation fence or the existing credential-reference guard race.
    pub(crate) fn commit_storage_repair_if<F>(
        &mut self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        self.commit_staged_storage_repair_if(
            connection_id,
            expected_ref,
            credential_ref,
            probe_evidence,
            None,
            admitted,
        )
    }

    /// A self-source repair additionally consumes only the exact staged
    /// operation it verified. A newer staged operation makes the commit a
    /// no-op; repairs from another source never clear pending repair input.
    pub(crate) fn commit_staged_storage_repair_if<F>(
        &mut self,
        connection_id: ConnectionId,
        expected_ref: Option<CredentialRef>,
        credential_ref: CredentialRef,
        probe_evidence: serde_json::Value,
        expected_staged_operation: Option<OperationId>,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        let mut record = self
            .get_setup_by_connection(connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))?;
        let now = schema::checked_i64(schema::now_ms())?;
        let evidence_text = probe_evidence.to_string();
        {
            let account = self.account_conn(record.account_key)?;
            let tx = account.unchecked_transaction()?;
            if let Some(expected) = expected_staged_operation {
                let scope = pending_repair_scope(record.setup_id);
                let pending = query_optional(
                    &tx,
                    "SELECT value_json FROM settings WHERE scope_id = ?1",
                    params![scope],
                    |row| {
                        let text: String = row.get(0)?;
                        Ok(text)
                    },
                )?;
                let current_operation = pending
                    .as_deref()
                    .map(|text| c::from_json::<serde_json::Value>("value_json", text))
                    .transpose()?
                    .and_then(|value| {
                        value
                            .get("operation_id")
                            .and_then(serde_json::Value::as_str)
                            .and_then(|text| text.parse::<OperationId>().ok())
                    });
                if current_operation != Some(expected) {
                    return Ok(None);
                }
            }
            let changed = tx.execute(
                "UPDATE connections SET s3_ref = ?2, updated_at_ms = ?3
                  WHERE connection_id = ?1 AND s3_ref IS ?4",
                params![
                    connection_id.as_bytes().as_slice(),
                    credential_ref.0.as_str(),
                    now,
                    expected_ref.as_ref().map(|reference| reference.0.as_str()),
                ],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            // The setup journal names the same record and carries the fresh
            // evidence in the same transaction: a later probe of this
            // connection loads the repaired pair, never the replaced one.
            let journal = tx.execute(
                "UPDATE setup_intents SET credential_ref = ?2, probe_evidence_json = ?3,
                        preview_json = CASE WHEN preview_json IS NULL THEN NULL
                            ELSE json_set(preview_json, '$.credential_ref', ?2,
                                '$.evidence_generation', evidence_generation + 1) END,
                        evidence_generation = evidence_generation + 1, updated_at_ms = ?4
                  WHERE setup_id = ?1",
                params![
                    record.setup_id.as_bytes().as_slice(),
                    credential_ref.0.as_str(),
                    evidence_text,
                    now
                ],
            )?;
            if journal == 0 {
                return Err(StateError::UnknownSetup(record.setup_id));
            }
            if expected_staged_operation.is_some() {
                tx.execute(
                    "DELETE FROM settings WHERE scope_id = ?1",
                    params![pending_repair_scope(record.setup_id)],
                )?;
            }
            tx.commit()?;
        }
        record.credential_ref = Some(credential_ref);
        record.probe_evidence_json = Some(probe_evidence);
        record.evidence_generation += 1;
        if let Some(preview) = record.preview_json.as_mut() {
            preview["credential_ref"] = serde_json::Value::String(
                record
                    .credential_ref
                    .as_ref()
                    .expect("just committed")
                    .0
                    .clone(),
            );
            preview["evidence_generation"] = serde_json::Value::from(record.evidence_generation);
        }
        self.control.execute(
            "UPDATE connections SET s3_ref = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
            params![
                connection_id.as_bytes().as_slice(),
                record
                    .credential_ref
                    .as_ref()
                    .map(|reference| reference.0.as_str()),
                now,
            ],
        )?;
        let mirror = Self::setup_mirror_of(&record)?;
        self.write_setup_control_mirror(&mirror)?;
        {
            let account = self.account_conn(record.account_key)?;
            account.execute(
                "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
                params![record.setup_id.as_bytes().as_slice()],
            )?;
        }
        record.control_committed = true;
        Ok(Some(record))
    }

    /// Persists freshly observed visibility only if the durable visibility
    /// revision is still the one that Connect read before observing the
    /// bucket. The accepted release revision is separate from that observation:
    /// a newer Public preview makes the older release stale, and a rejected
    /// Private replay durably records that Public consent is still outstanding.
    /// The result distinguishes an installed observation revision, an accepted
    /// release revision, and a still-current Public block requiring quiesce.
    /// The final runtime-map release revalidates the accepted revision and its
    /// worker-stamped global release revision immediately before unpausing.
    pub(crate) fn record_connected_visibility_if<F>(
        &mut self,
        connection_id: ConnectionId,
        public: bool,
        expected_revision: u64,
        accept_public_history: bool,
        admitted: F,
    ) -> SResult<(Option<u64>, Option<u64>, Option<u64>)>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok((None, None, None));
        }
        let setup = self
            .get_setup_by_connection(connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))?;
        // The account connection commits before the setup journal reaches
        // Connected. That registered but still-Active reservation needs the
        // same immediate Public safety observation as a fully mirrored one.
        let connection = self
            .get_connection(setup.account_key, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))?;
        let preview_revision = setup
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get("visibility_revision"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let connection_revision = connection
            .config_json
            .get("visibility_revision")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let current_revision = preview_revision.max(connection_revision);
        if current_revision != expected_revision {
            let current_public = setup
                .preview_json
                .as_ref()
                .and_then(|preview| preview.get("visibility"))
                .and_then(serde_json::Value::as_str)
                .or_else(|| {
                    connection
                        .config_json
                        .get("visibility")
                        .and_then(serde_json::Value::as_str)
                })
                == Some("public");
            let current_public_release_accepted = connection
                .config_json
                .get("accepted_visibility_revision")
                .and_then(serde_json::Value::as_u64)
                == Some(current_revision)
                && connection
                    .config_json
                    .get("public_consent_required")
                    .and_then(serde_json::Value::as_bool)
                    != Some(true);
            if current_public && !current_public_release_accepted {
                let mut config = connection.config_json;
                config["public_consent_required"] = serde_json::Value::Bool(true);
                self.mutate_setup_with_connection_config(
                    setup.setup_id,
                    Some((connection_id, config)),
                    |record| {
                        let preview = record.preview_json.as_mut().ok_or_else(|| {
                            StateError::invalid_state(
                                "setup",
                                setup.setup_id,
                                "connected visibility requires an accepted preview",
                            )
                        })?;
                        preview["public_consent_required"] = serde_json::Value::Bool(true);
                        Ok(())
                    },
                )?;
                // This older observation did not advance visibility, but the
                // current durable release is still blocked. The provider
                // revalidates that fact under the release permit before pausing.
                return Ok((None, None, Some(current_revision)));
            }
            // In particular, an older refusal observing an already accepted
            // current Public revision installs nothing and has no runtime effect.
            return Ok((None, None, None));
        }
        let next_revision = current_revision.checked_add(1).ok_or_else(|| {
            StateError::invalid_state(
                "setup",
                setup.setup_id,
                "visibility revision exhausted its durable representation",
            )
        })?;
        let visibility = if public { "public" } else { "private" };
        let consent_required = public && !accept_public_history;
        let mut config = connection.config_json;
        config["visibility"] = serde_json::Value::String(visibility.to_owned());
        config["visibility_revision"] = serde_json::Value::from(next_revision);
        if !consent_required {
            config["accepted_visibility_revision"] = serde_json::Value::from(next_revision);
        }
        config["public_consent_required"] = serde_json::Value::Bool(consent_required);
        self.mutate_setup_with_connection_config(
            setup.setup_id,
            Some((connection_id, config)),
            |record| {
                let preview = record.preview_json.as_mut().ok_or_else(|| {
                    StateError::invalid_state(
                        "setup",
                        setup.setup_id,
                        "connected visibility requires an accepted preview",
                    )
                })?;
                preview["visibility"] = serde_json::Value::String(visibility.to_owned());
                preview["visibility_revision"] = serde_json::Value::from(next_revision);
                if !consent_required {
                    preview["accepted_visibility_revision"] =
                        serde_json::Value::from(next_revision);
                }
                preview["public_consent_required"] = serde_json::Value::Bool(consent_required);
                Ok(())
            },
        )?;
        Ok((
            Some(next_revision),
            (!consent_required).then_some(next_revision),
            consent_required.then_some(next_revision),
        ))
    }

    /// Attaches the local-root proof and access mode chosen at preview time.
    /// This compatibility entry point reports a lost review or durable-root
    /// guard as an invalid state; provider preview dispatch uses the guarded
    /// form below to return `PreviewChanged` instead.
    pub(crate) fn attach_setup_preview(
        &mut self,
        setup_id: SetupId,
        mut preview: serde_json::Value,
        root_path: PathBuf,
        mode: ConnectionMode,
    ) -> SResult<SetupRecord> {
        // Legacy callers of this compatibility API did not serialize the
        // generation they had just observed through this same worker. Fill
        // only that omitted field; an explicitly stale generation still goes
        // through the guarded comparison below and is rejected.
        if preview.get("evidence_generation").is_none() {
            let generation = self
                .get_setup(setup_id)?
                .ok_or(StateError::UnknownSetup(setup_id))?
                .evidence_generation;
            preview["evidence_generation"] = serde_json::Value::from(generation);
        }
        self.attach_setup_preview_guarded(setup_id, None, preview, root_path, mode)?
            .ok_or_else(|| {
                StateError::invalid_state(
                    "setup",
                    setup_id,
                    "the preview or the connection's durable root changed",
                )
            })
    }

    /// Replaces a preview only while its exact predecessor is current and the
    /// candidate still names the connection's current durable remote root.
    /// Both checks run on the worker immediately before the write, never on a
    /// provider snapshot captured before network and local-scan awaits.
    pub(crate) fn attach_setup_preview_guarded(
        &mut self,
        setup_id: SetupId,
        expected_review: Option<(SetupId, u64)>,
        mut preview: serde_json::Value,
        root_path: PathBuf,
        mode: ConnectionMode,
    ) -> SResult<Option<SetupRecord>> {
        let text = root_path
            .to_str()
            .ok_or_else(|| StateError::NonUtf8Path(root_path.clone()))?
            .to_owned();
        let root_path = PathBuf::from(&text);
        let current = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        // The candidate carries the credential generation it actually
        // observed before network/local-scan awaits. Standalone previews have
        // no expected review ID, but they are equally required to pass this
        // fence: an old pair's slow preview must never overwrite a newer one.
        let observed_generation = preview
            .get("evidence_generation")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if current.evidence_generation != observed_generation {
            return Ok(None);
        }
        if let Some((expected_id, expected_generation)) = expected_review {
            let current_id = current
                .preview_json
                .as_ref()
                .and_then(|preview| preview.get("preview_id"))
                .and_then(serde_json::Value::as_str)
                .and_then(|value| value.parse::<SetupId>().ok());
            if current_id != Some(expected_id) || current.evidence_generation != expected_generation
            {
                return Ok(None);
            }
        }
        if let Some(prior) = current.preview_json.as_ref() {
            let binding_confirmed = mode == ConnectionMode::Writable
                && (prior
                    .get("binding_confirmed")
                    .and_then(serde_json::Value::as_bool)
                    .or_else(|| {
                        prior
                            .get("binding_observed")
                            .and_then(serde_json::Value::as_bool)
                    })
                    == Some(true));
            let binding_dispatched = mode == ConnectionMode::Writable
                && prior
                    .get("binding_dispatched")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true);
            if binding_confirmed || binding_dispatched {
                // Consent and replaceable observations may be superseded, but
                // a confirmed or dispatched remote identity cannot. A delayed
                // standalone preview retains the exact root and bootstrap IDs;
                // a different identity is refused instead of replacing the
                // binding this device already dispatched or confirmed.
                for key in ["root_item_id", "bootstrap"] {
                    if let Some(confirmed) = prior.get(key) {
                        if preview
                            .get(key)
                            .is_some_and(|candidate| candidate != confirmed)
                        {
                            return Ok(None);
                        }
                        preview[key] = confirmed.clone();
                    }
                }
                if binding_confirmed {
                    preview["binding_confirmed"] = serde_json::Value::Bool(true);
                }
                if binding_dispatched {
                    preview["binding_dispatched"] = serde_json::Value::Bool(true);
                }
                if prior
                    .get("binding_observed")
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    preview["binding_observed"] = serde_json::Value::Bool(true);
                }
                // A preview refresh cannot clear an outstanding claim or turn
                // the latest unanswered/rejected outcome into a different one.
                // Only the operation owning that claim may settle it; a proven
                // rejection is then the sole state that permits another create.
                for key in [
                    "binding_create_claim",
                    "binding_create_rejected",
                    "binding_create_unanswered",
                ] {
                    if let Some(value) = prior.get(key) {
                        preview[key] = value.clone();
                    }
                }
            }
            // Established HEAD evidence is monotonic even without a binding:
            // a delayed empty preview cannot erase a HEAD-only review and turn
            // its later loss into authorization to initialize. This protection
            // precedes the first Applied baseline and is independent of the
            // original Enable intent.
            let prior_has_head = prior
                .get("head_generation")
                .and_then(serde_json::Value::as_str)
                .is_some()
                && prior
                    .get("head_commit_id")
                    .and_then(serde_json::Value::as_str)
                    .is_some();
            let prior_established = prior_has_head
                || prior
                    .get("established")
                    .and_then(serde_json::Value::as_bool)
                    .or_else(|| {
                        prior
                            .get("enable")
                            .and_then(serde_json::Value::as_bool)
                            .map(|enable| !enable)
                    })
                    == Some(true);
            if prior_established {
                preview["established"] = serde_json::Value::Bool(true);
                let candidate_has_head = preview
                    .get("head_generation")
                    .and_then(serde_json::Value::as_str)
                    .is_some()
                    || preview
                        .get("head_commit_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some();
                let prior_head = prior
                    .get("head_generation")
                    .and_then(serde_json::Value::as_str)
                    .zip(
                        prior
                            .get("head_commit_id")
                            .and_then(serde_json::Value::as_str),
                    );
                if !candidate_has_head && let Some((generation, commit)) = prior_head {
                    preview["enable"] = serde_json::Value::Bool(false);
                    preview["head_generation"] = serde_json::Value::String(generation.to_owned());
                    preview["head_commit_id"] = serde_json::Value::String(commit.to_owned());
                }
            }
            // Release consent is durable independently of whichever preview
            // document is current. A delayed preview cannot erase an
            // outstanding public-consent requirement or its accepted revision.
            for key in ["accepted_visibility_revision", "public_consent_required"] {
                if let Some(value) = prior.get(key) {
                    preview[key] = value.clone();
                }
            }
        }
        let mut visibility_update = None;
        if let Some(connection) = self.get_connection(current.account_key, current.connection_id)? {
            if connection.root_path != root_path || connection.mode != mode {
                return Ok(None);
            }
            if let Some(durable_root) = connection
                .config_json
                .get("root_item_id")
                .and_then(serde_json::Value::as_str)
                && preview
                    .get("root_item_id")
                    .and_then(serde_json::Value::as_str)
                    != Some(durable_root)
            {
                return Ok(None);
            }
            for key in ["accepted_visibility_revision", "public_consent_required"] {
                if let Some(value) = connection.config_json.get(key) {
                    preview[key] = value.clone();
                }
            }
            let visibility = preview
                .get("visibility")
                .and_then(serde_json::Value::as_str)
                .filter(|value| matches!(*value, "private" | "public"))
                .map(str::to_owned);
            if current.status == SetupStatus::Connected
                && let Some(visibility) = visibility
            {
                let preview_revision = current
                    .preview_json
                    .as_ref()
                    .and_then(|preview| preview.get("visibility_revision"))
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let connection_revision = connection
                    .config_json
                    .get("visibility_revision")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                let current_revision = preview_revision.max(connection_revision);
                let candidate_revision = preview
                    .get("visibility_revision")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                if candidate_revision != current_revision {
                    // A held preview observed an older visibility. Do not
                    // let it replace the journal or make the next replay
                    // disagree with the connection's newer revision.
                    return Ok(None);
                }
                let next_revision = current_revision.checked_add(1).ok_or_else(|| {
                    StateError::invalid_state(
                        "setup",
                        setup_id,
                        "visibility revision exhausted its durable representation",
                    )
                })?;
                preview["visibility_revision"] = serde_json::Value::from(next_revision);
                visibility_update =
                    Some((connection.config_json.clone(), visibility, next_revision));
            }
        }
        let connection_config = visibility_update.map(|(mut config, visibility, revision)| {
            config["visibility"] = serde_json::Value::String(visibility);
            config["visibility_revision"] = serde_json::Value::from(revision);
            (current.connection_id, config)
        });
        let record =
            self.mutate_setup_with_connection_config(setup_id, connection_config, |record| {
                let same_connected_review = record.status == SetupStatus::Connected
                    && record.root_path.as_ref() == Some(&root_path)
                    && record.mode == Some(mode);
                if record.status != SetupStatus::Active && !same_connected_review {
                    return Err(StateError::invalid_state(
                        "setup",
                        setup_id,
                        "setup is not active or the connected root/mode changed",
                    ));
                }
                record.preview_json = Some(preview);
                record.root_path = Some(root_path);
                record.mode = Some(mode);
                if record.phase < SetupPhase::PreviewReady {
                    record.phase = SetupPhase::PreviewReady;
                }
                Ok(())
            })?;
        Ok(Some(record))
    }

    /// Atomically claims the exact reviewed binding identity before its
    /// conditional create is dispatched. Only an unclaimed, unconfirmed
    /// identity may be claimed; a second Connect cannot send another PUT after
    /// the first has confirmed, even if the remote key is removed afterwards.
    /// Dispatch/rejection markers deliberately survive consent replacement:
    /// those events invalidate review IDs, never the immutable identity sent.
    pub(crate) fn dispatch_setup_binding(
        &mut self,
        setup_id: SetupId,
        preview_id: SetupId,
        evidence_generation: u64,
        operation_id: OperationId,
    ) -> SResult<Option<SetupRecord>> {
        let current = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        let current_preview = current.preview_json.as_ref();
        if current.evidence_generation != evidence_generation
            || current_preview
                .and_then(|preview| preview.get("preview_id"))
                .and_then(serde_json::Value::as_str)
                != Some(preview_id.to_string().as_str())
        {
            return Ok(None);
        }
        let preview = current_preview.ok_or_else(|| {
            StateError::invalid_state("setup", setup_id, "binding dispatch requires a preview")
        })?;
        let proven_noncreation = preview
            .get("binding_create_rejected")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if preview
            .get("binding_confirmed")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
            || preview
                .get("binding_create_claim")
                .and_then(serde_json::Value::as_str)
                .is_some()
            || (preview
                .get("binding_dispatched")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
                && !proven_noncreation)
        {
            return Ok(None);
        }
        let claim = operation_id.to_string();
        self.mutate_setup(setup_id, |record| {
            let preview = record.preview_json.as_mut().ok_or_else(|| {
                StateError::invalid_state("setup", setup_id, "binding dispatch requires a preview")
            })?;
            preview["binding_dispatched"] = serde_json::Value::Bool(true);
            preview["binding_create_claim"] = serde_json::Value::String(claim);
            preview["binding_create_rejected"] = serde_json::Value::Bool(false);
            preview["binding_create_unanswered"] = serde_json::Value::Bool(false);
            Ok(())
        })
        .map(Some)
    }

    /// Marks a live exact binding observation as confirmed independently of
    /// replaceable consent and credential generation. Observation also settles
    /// any outstanding claim: its later reply cannot create a second identity.
    pub(crate) fn confirm_setup_binding(
        &mut self,
        setup_id: SetupId,
    ) -> SResult<Option<SetupRecord>> {
        self.mutate_setup(setup_id, |record| {
            let preview = record.preview_json.as_mut().ok_or_else(|| {
                StateError::invalid_state(
                    "setup",
                    setup_id,
                    "binding confirmation requires a preview",
                )
            })?;
            preview["binding_dispatched"] = serde_json::Value::Bool(true);
            preview["binding_confirmed"] = serde_json::Value::Bool(true);
            preview["binding_create_claim"] = serde_json::Value::Null;
            preview["binding_create_rejected"] = serde_json::Value::Bool(false);
            preview["binding_create_unanswered"] = serde_json::Value::Bool(false);
            Ok(())
        })
        .map(Some)
    }

    /// Confirms a successful PUT only while its operation still owns the
    /// claim. If a live observation already confirmed the identity, completion
    /// is an idempotent no-op; a displaced older operation confirms nothing.
    pub(crate) fn confirm_setup_binding_create(
        &mut self,
        setup_id: SetupId,
        operation_id: OperationId,
    ) -> SResult<Option<SetupRecord>> {
        let current = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        let preview = current.preview_json.as_ref().ok_or_else(|| {
            StateError::invalid_state("setup", setup_id, "binding confirmation requires a preview")
        })?;
        if preview
            .get("binding_confirmed")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        {
            return Ok(Some(current));
        }
        if preview
            .get("binding_create_claim")
            .and_then(serde_json::Value::as_str)
            != Some(operation_id.to_string().as_str())
        {
            return Ok(None);
        }
        self.confirm_setup_binding(setup_id)
    }

    /// Releases one create claim and records the two unresolved outcomes
    /// separately. A definitive refusal proves non-creation and is retryable;
    /// an unanswered/ambiguous attempt retains that fact rather than being
    /// mislabeled rejected or confirmed. Only proven rejection unlocks another
    /// create, always with the same persisted immutable identity.
    pub(crate) fn settle_setup_binding_create(
        &mut self,
        setup_id: SetupId,
        operation_id: OperationId,
        proven_noncreation: bool,
    ) -> SResult<Option<SetupRecord>> {
        let current = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if current
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get("binding_create_claim"))
            .and_then(serde_json::Value::as_str)
            != Some(operation_id.to_string().as_str())
        {
            return Ok(None);
        }
        self.mutate_setup(setup_id, |record| {
            let preview = record.preview_json.as_mut().ok_or_else(|| {
                StateError::invalid_state(
                    "setup",
                    setup_id,
                    "binding settlement requires a preview",
                )
            })?;
            preview["binding_create_claim"] = serde_json::Value::Null;
            preview["binding_create_rejected"] = serde_json::Value::Bool(proven_noncreation);
            preview["binding_create_unanswered"] = serde_json::Value::Bool(!proven_noncreation);
            Ok(())
        })
        .map(Some)
    }

    pub(crate) fn record_created_resources(
        &mut self,
        setup_id: SetupId,
        resources: Vec<CreatedResource>,
    ) -> SResult<SetupRecord> {
        self.mutate_setup(setup_id, |record| {
            record.created_resources = resources;
            Ok(())
        })
    }

    pub(crate) fn fail_setup(&mut self, setup_id: SetupId, reason: String) -> SResult<SetupRecord> {
        self.mutate_setup(setup_id, |record| {
            record.status = SetupStatus::Failed;
            record.failure_reason = Some(reason);
            Ok(())
        })
    }

    /// Re-activates a failed setup and completes whichever journal side is
    /// missing. Explicit, never automatic.
    pub(crate) fn resume_setup(&mut self, setup_id: SetupId) -> SResult<SetupRecord> {
        let record = self.mutate_setup(setup_id, |record| {
            if record.status == SetupStatus::Failed {
                record.status = SetupStatus::Active;
                record.failure_reason = None;
            }
            Ok(())
        })?;
        if record.phase >= SetupPhase::Registering {
            return self.finalize_setup(setup_id);
        }
        Ok(record)
    }

    /// Finalizes only the exact accepted preview still present when this
    /// worker job executes. No registry side changes when its identity, root,
    /// mode, credential generation or account-activation fence is stale.
    pub(crate) fn finalize_setup_preview<F>(
        &mut self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if !Self::matches_accepted_preview(
            &record,
            preview_id,
            &root_path,
            mode,
            evidence_generation,
            None,
        ) {
            return Ok(None);
        }
        self.finalize_setup(setup_id).map(Some)
    }

    /// Finalizes with the exact immutable credential reference measured by the
    /// post-consent probe, independently of the current preview's own contents.
    pub(crate) fn finalize_setup_preview_probed<F>(
        &mut self,
        setup_id: SetupId,
        preview: ProbedSetupPreview,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if !Self::matches_accepted_preview(
            &record,
            preview.preview_id,
            &preview.root_path,
            preview.mode,
            preview.evidence_generation,
            Some(&preview.credential),
        ) {
            return Ok(None);
        }
        self.finalize_setup(setup_id).map(Some)
    }

    fn matches_accepted_preview(
        record: &SetupRecord,
        preview_id: SetupId,
        root_path: &Path,
        mode: ConnectionMode,
        evidence_generation: u64,
        probed_credential: Option<&CredentialRef>,
    ) -> bool {
        let Some(preview) = record.preview_json.as_ref() else {
            return false;
        };
        if probed_credential
            .is_some_and(|expected| record.credential_ref.as_ref() != Some(expected))
        {
            return false;
        }
        let credential_matches = match preview
            .get("credential_ref")
            .and_then(serde_json::Value::as_str)
        {
            Some(expected) => {
                record.credential_ref.as_ref().map(|value| value.0.as_str()) == Some(expected)
            }
            // Pre-versioned read-only reviews carried no credential input.
            None => true,
        };
        record.root_path.as_deref() == Some(root_path)
            && record.mode == Some(mode)
            && record.evidence_generation == evidence_generation
            && credential_matches
            && preview
                .get("preview_id")
                .and_then(serde_json::Value::as_str)
                == Some(preview_id.to_string().as_str())
    }

    /// Idempotently commits a setup to the connection registry in both
    /// databases. The account-side row and the control-side row are separate
    /// transactions, reconciled by `reconcile_setup_commits`.
    pub(crate) fn finalize_setup(&mut self, setup_id: SetupId) -> SResult<SetupRecord> {
        let mut record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if record.status == SetupStatus::Failed {
            return Err(StateError::invalid_state(
                "setup",
                setup_id,
                "setup failed and must be resumed first",
            ));
        }
        if record.phase < SetupPhase::PreviewReady {
            return Err(StateError::IllegalSetupTransition {
                from: record.phase,
                to: SetupPhase::Registering,
            });
        }
        let root_path = record
            .root_path
            .as_ref()
            .map(|p| {
                p.to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| StateError::NonUtf8Path(p.clone()))
            })
            .transpose()?
            .unwrap_or_default();
        let mode = record.mode.unwrap_or(ConnectionMode::ReadOnly);
        let now = schema::checked_i64(schema::now_ms())?;
        let config = setup_config(&record);
        let config_text = c::to_json("config_json", &config)?;
        // The account's credential_ref names its OAuth envelope; the setup's
        // credential_ref names its publication (S3) envelope. Both are DPAPI
        // file names, never credential bytes.
        let account_record = self
            .get_account(record.account_key)?
            .ok_or(StateError::UnknownAccount(record.account_key))?;
        let oauth_ref = Some(account_record.credential_ref.0.clone());
        let s3_ref = record.credential_ref.as_ref().map(|r| r.0.clone());

        // Account-side registry commit. The registry row and its durable
        // event/scan bookkeeping land in one transaction: a finalized
        // connection is never registered without the row that must record
        // every later notification.
        {
            let account = self.account_conn(record.account_key)?;
            let tx = account.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO connections
                   (connection_id, account_key, workspace_id, owner_kind, owner_id, owner_namespace, bucket_id,
                    bucket_name, prefix, root_path, volume_guid, volume_serial, sync_root_id, oauth_ref, s3_ref,
                    schema_version, mode, observed_commit, published_commit, applied_commit, config_json,
                    created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, NULL, ?11, ?12, 1, ?13,
                         NULL, NULL, NULL, ?14, ?15, ?15)
                 ON CONFLICT(connection_id) DO UPDATE SET
                   root_path = excluded.root_path, oauth_ref = excluded.oauth_ref, s3_ref = excluded.s3_ref,
                   mode = excluded.mode, config_json = excluded.config_json, updated_at_ms = excluded.updated_at_ms",
                params![
                    record.connection_id.as_bytes().as_slice(),
                    record.account_key.as_bytes().as_slice(),
                    record.binding.workspace_id.as_bytes().as_slice(),
                    s::owner_kind_text(record.binding.bucket.owner_kind),
                    record.binding.bucket.owner_id.as_str(),
                    record.binding.bucket.owner_namespace.as_str(),
                    record.binding.bucket.bucket_id.as_str(),
                    record.binding.bucket.bucket_name.as_str(),
                    record.binding.prefix.as_str(),
                    root_path,
                    oauth_ref,
                    s3_ref,
                    s::mode_text(mode),
                    config_text,
                    now,
                ],
            )?;
            // The event/scan bookkeeping row lands in the same transaction:
            // a finalized connection is never registered without the row that
            // must record every later notification. It claims no cursor, no
            // pending refresh and no scan evidence.
            ensure_event_cursor_row(&tx, record.connection_id, now)?;
            tx.commit()?;
        }
        record.account_committed = true;

        // Control-side registry commit (idempotent upsert).
        self.control.execute(
            "INSERT INTO connections
               (connection_id, account_key, workspace_id, owner_kind, owner_id, owner_namespace, bucket_id,
                bucket_name, prefix, root_path, mode, registered, volume_guid, volume_serial, sync_root_id,
                oauth_ref, s3_ref, config_json, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, NULL, NULL, NULL, ?12, ?13, ?14, ?15, ?15)
             ON CONFLICT(connection_id) DO UPDATE SET
               root_path = excluded.root_path, mode = excluded.mode, registered = 1,
               oauth_ref = excluded.oauth_ref, s3_ref = excluded.s3_ref,
               config_json = excluded.config_json, updated_at_ms = excluded.updated_at_ms",
            params![
                record.connection_id.as_bytes().as_slice(),
                record.account_key.as_bytes().as_slice(),
                record.binding.workspace_id.as_bytes().as_slice(),
                s::owner_kind_text(record.binding.bucket.owner_kind),
                record.binding.bucket.owner_id.as_str(),
                record.binding.bucket.owner_namespace.as_str(),
                record.binding.bucket.bucket_id.as_str(),
                record.binding.bucket.bucket_name.as_str(),
                record.binding.prefix.as_str(),
                root_path,
                s::mode_text(mode),
                oauth_ref,
                s3_ref,
                config_text,
                now,
            ],
        )?;
        record.control_committed = true;

        record.phase = SetupPhase::Connected;
        record.status = SetupStatus::Connected;
        let mirror = Self::setup_mirror_of(&record)?;
        self.write_setup_control_mirror(&mirror)?;
        {
            let account = self.account_conn(record.account_key)?;
            account.execute(
                "UPDATE setup_intents SET phase = ?2, status = ?3, account_committed = 1, control_committed = 1,
                        updated_at_ms = ?4
                 WHERE setup_id = ?1",
                params![
                    setup_id.as_bytes().as_slice(),
                    s::phase_text(record.phase),
                    s::setup_status_text(record.status),
                    now,
                ],
            )?;
        }
        Ok(record)
    }

    /// Reconciles a connected replay only while the accepted preview and
    /// account-activation fence are still current at the actual worker job.
    pub(crate) fn reconcile_setup_commits_preview<F>(
        &mut self,
        setup_id: SetupId,
        preview_id: SetupId,
        root_path: PathBuf,
        mode: ConnectionMode,
        evidence_generation: u64,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if !Self::matches_accepted_preview(
            &record,
            preview_id,
            &root_path,
            mode,
            evidence_generation,
            None,
        ) {
            return Ok(None);
        }
        self.reconcile_setup_commits(setup_id).map(Some)
    }

    /// Reconciles a connected writable replay only while the exact credential
    /// reference used for its post-consent probe is still installed.
    pub(crate) fn reconcile_setup_commits_preview_probed<F>(
        &mut self,
        setup_id: SetupId,
        preview: ProbedSetupPreview,
        admitted: F,
    ) -> SResult<Option<SetupRecord>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if !Self::matches_accepted_preview(
            &record,
            preview.preview_id,
            &preview.root_path,
            preview.mode,
            preview.evidence_generation,
            Some(&preview.credential),
        ) {
            return Ok(None);
        }
        self.reconcile_setup_commits(setup_id).map(Some)
    }

    /// Completes whichever commit side of a setup journal entry is missing.
    /// The mirror is rewritten idempotently, so a lost control-side row is
    /// repaired even when the account side believed it had been written.
    pub(crate) fn reconcile_setup_commits(&mut self, setup_id: SetupId) -> SResult<SetupRecord> {
        let record = self
            .get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))?;
        if record.phase == SetupPhase::Connected
            && (!record.account_committed || !record.control_committed)
        {
            return self.finalize_setup(setup_id);
        }
        let mirror = Self::setup_mirror_of(&record)?;
        self.write_setup_control_mirror(&mirror)?;
        let account = self.account_conn(record.account_key)?;
        account.execute(
            "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
            params![setup_id.as_bytes().as_slice()],
        )?;
        self.get_setup(setup_id)?
            .ok_or(StateError::UnknownSetup(setup_id))
    }

    /// Reconciles the connection registry: connected setups become registry
    /// rows; draft rows are never deleted silently. Every registered
    /// connection is repaired to hold its durable event/scan bookkeeping, so
    /// connected setups finalized before that bookkeeping existed (and rows
    /// restored from an interrupted finalization) work through the normal
    /// open/reconcile path. An existing row is never rewritten: unknown scan
    /// evidence stays unknown and deletion-ineligible.
    ///
    /// It also repairs the residue of an interrupted `remove_connection`: the
    /// account commit (row removal plus setup abandonment) precedes the
    /// control cleanup, so a crash in between can leave a control-side
    /// connection mirror and/or an un-abandoned setup registry row behind.
    /// The account-side journals are authoritative: an abandoned setup gets
    /// its mirror rewritten, and a control connection row with no account-side
    /// row is stale and deleted — the account row is never resurrected.
    pub(crate) fn reconcile_connections(&mut self) -> SResult<Vec<ConnectionRecord>> {
        let setups = self.list_setups(None)?;
        for setup in setups {
            if setup.status == SetupStatus::Connected
                && (!setup.account_committed || !setup.control_committed)
            {
                self.finalize_setup(setup.setup_id)?;
            }
        }
        // Stale control residue of an interrupted unlink: for every abandoned
        // setup the account-side journal is authoritative, so the control
        // connection mirror is deleted and the setup mirror rewritten to
        // `abandoned` — idempotently, and without ever resurrecting the
        // account row.
        for setup in self.list_setups(None)? {
            if setup.status != SetupStatus::Abandoned {
                continue;
            }
            self.control.execute(
                "DELETE FROM connections WHERE connection_id = ?1",
                params![setup.connection_id.as_bytes().as_slice()],
            )?;
            if !setup.control_committed {
                let mirror = Self::setup_mirror_of(&setup)?;
                self.write_setup_control_mirror(&mirror)?;
                let conn = self.account_conn(setup.account_key)?;
                conn.execute(
                    "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
                    params![setup.setup_id.as_bytes().as_slice()],
                )?;
            }
        }
        let mut out = Vec::new();
        for account in self.list_accounts()? {
            let conn = self.account_conn(account.account_key)?;
            out.extend(query_many(
                conn,
                &format!(
                    "SELECT {ACCOUNT_CONNECTION_COLUMNS} FROM connections ORDER BY created_at_ms"
                ),
                [],
                s::read_account_connection,
            )?);
        }
        let now = schema::checked_i64(schema::now_ms())?;
        for record in &out {
            let conn = self.account_conn(record.account_key)?;
            ensure_event_cursor_row(conn, record.connection_id, now)?;
        }
        Ok(out)
    }

    // ---------------------------------------------------------------
    // Connection registry and publication baselines (account database)
    // ---------------------------------------------------------------

    pub(crate) fn get_connection(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Option<ConnectionRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            &format!(
                "SELECT {ACCOUNT_CONNECTION_COLUMNS} FROM connections WHERE connection_id = ?1"
            ),
            params![connection_id.as_bytes().as_slice()],
            s::read_account_connection,
        )
    }

    pub(crate) fn list_connections(
        &mut self,
        account: AccountKey,
    ) -> SResult<Vec<ConnectionRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!("SELECT {ACCOUNT_CONNECTION_COLUMNS} FROM connections ORDER BY created_at_ms"),
            [],
            s::read_account_connection,
        )
    }

    pub(crate) fn set_connection_root(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        root_path: &Path,
    ) -> SResult<()> {
        let text = root_path
            .to_str()
            .ok_or_else(|| StateError::NonUtf8Path(root_path.to_owned()))?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE connections SET root_path = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
            params![
                connection_id.as_bytes().as_slice(),
                text,
                schema::checked_i64(schema::now_ms())?
            ],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownConnection(connection_id));
        }
        Ok(())
    }

    /// Unlinks one connection. The account-local `connections` row (cascading
    /// every connection-scoped work table) and the abandonment of its setup
    /// intent commit in ONE account transaction, so no intermediate state can
    /// lose the setup journal entry. The two-database failure order is
    /// deliberate: the account commit lands first; the control-side connection
    /// mirror and setup registry follow in their own commits. A crash in
    /// between leaves control residue that `reconcile_connections` repairs
    /// without ever resurrecting the account row. Only state rows are removed:
    /// physical snapshots, recovery files and credential envelopes belong to
    /// the caller and are never touched here.
    pub(crate) fn remove_connection(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<()> {
        // Validate membership first so an unknown id never mutates anything,
        // and so UnknownConnection stays distinct from UnknownSetup.
        if self.get_connection(account, connection_id)?.is_none() {
            return Err(StateError::UnknownConnection(connection_id));
        }
        let setup = match self.get_setup_by_connection(connection_id)? {
            Some(record) if record.account_key == account => Some(record),
            _ => None,
        };
        let now = schema::checked_i64(schema::now_ms())?;
        let failure_reason = setup
            .as_ref()
            .and_then(|record| record.failure_reason.clone())
            .or_else(|| Some("connection unlinked".to_owned()));
        // Account-side transaction: the connection row (whose ON DELETE
        // CASCADE covers items, filesystem identities, common bases, local
        // observations, outbox, snapshots, transfers, commits, event cursors,
        // conflicts and local actions) and the setup-intent abandonment land
        // together. `control_committed = 0` marks the mirror as owed.
        {
            let conn = self.account_conn(account)?;
            let tx = conn.unchecked_transaction()?;
            let changed = tx.execute(
                "DELETE FROM connections WHERE connection_id = ?1",
                params![connection_id.as_bytes().as_slice()],
            )?;
            if changed == 0 {
                return Err(StateError::UnknownConnection(connection_id));
            }
            // Connection-scoped settings (the pause intent and the explicit
            // disconnect marker) are the connection's own bookkeeping: they
            // leave with it inside the same transaction, so an unlinked drive
            // can never keep an orphan marker row and a live unlink can never
            // leave a stale reconnect row behind.
            tx.execute(
                "DELETE FROM settings WHERE scope_id LIKE ?1",
                params![format!("connection/{}/%", connection_id)],
            )?;
            if let Some(record) = &setup {
                let updated = tx.execute(
                    "UPDATE setup_intents
                        SET status = 'abandoned', failure_reason = ?2, control_committed = 0, updated_at_ms = ?3
                      WHERE setup_id = ?1",
                    params![
                        record.setup_id.as_bytes().as_slice(),
                        failure_reason,
                        now,
                    ],
                )?;
                if updated == 0 {
                    return Err(StateError::UnknownSetup(record.setup_id));
                }
            }
            tx.commit()?;
        }
        // Control-side commits follow the account commit. The connection
        // mirror is deleted first; the setup registry abandonment lands last,
        // so an interruption leaves only a stale mirror or an un-abandoned
        // registry row — both repaired by `reconcile_connections`.
        self.control.execute(
            "DELETE FROM connections WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice()],
        )?;
        if let Some(record) = &setup {
            let mut mirror = Self::setup_mirror_of(record)?;
            mirror.status = SetupStatus::Abandoned;
            mirror.failure_reason = failure_reason;
            self.write_setup_control_mirror(&mirror)?;
            let conn = self.account_conn(account)?;
            conn.execute(
                "UPDATE setup_intents SET control_committed = 1 WHERE setup_id = ?1",
                params![record.setup_id.as_bytes().as_slice()],
            )?;
        }
        Ok(())
    }

    pub(crate) fn baseline(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<PublicationBaseline> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT observed_commit, published_commit, applied_commit FROM connections WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice()],
            s::read_baseline,
        )?
        .ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn status_evidence(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<ConnectionStatusEvidence> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT c.observed_commit, c.published_commit, c.applied_commit,
                    e.connection_id, e.cursor, e.pending_head_refresh, e.volume_id, e.journal_id,
                    e.usn_cursor, e.scan_epoch, e.scan_complete, e.scan_invalidated,
                    e.head_refresh_generation
             FROM connections AS c
             LEFT JOIN event_cursors AS e ON e.connection_id = c.connection_id
             WHERE c.connection_id = ?1",
            params![connection_id.as_bytes().as_slice()],
            s::read_status_evidence,
        )?
        .ok_or(StateError::UnknownConnection(connection_id))
    }

    /// Returns pending actions that are not deferred behind an unresolved
    /// requeued directory creation. Those descendants intentionally remain
    /// pending while the parent and their previous base records are retained;
    /// every other pending action continues to fence `Applied`.
    fn non_deferred_pending_actions(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<LocalAction>> {
        let requeued =
            self.list_local_actions(account, connection_id, Some(LocalActionState::Requeued))?;
        let mut deferred_paths = Vec::new();
        for action in requeued {
            if action.kind != LocalActionKind::CreatePlaceholder {
                continue;
            }
            let operation = OperationId::from_uuid(*action.action_id.as_uuid()).map_err(|_| {
                StateError::invalid_state(
                    "local_action",
                    action.action_id,
                    "invalid replacement operation",
                )
            })?;
            if self
                .outbox_entry(account, connection_id, operation)?
                .is_none_or(|entry| entry.state != OutboxState::Complete)
                && let Some(path) = action.target_path.as_ref().or(action.source_path.as_ref())
            {
                deferred_paths.push(path.clone());
            }
        }
        Ok(self
            .pending_local_actions(account, connection_id)?
            .into_iter()
            .filter(|action| {
                let Some(path) = action.target_path.as_ref().or(action.source_path.as_ref()) else {
                    return true;
                };
                !deferred_paths
                    .iter()
                    .any(|parent| path != parent && path.starts_with(parent))
            })
            .collect())
    }

    /// Advances one publication baseline. `Applied` is refused while any local
    /// action is still pending: applied never runs ahead of durable local
    /// outcomes.
    pub(crate) fn set_baseline(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        kind: BaselineKind,
        commit: Option<CommitId>,
    ) -> SResult<PublicationBaseline> {
        if matches!(kind, BaselineKind::Applied) && commit.is_some() {
            let pending = self.non_deferred_pending_actions(account, connection_id)?;
            if !pending.is_empty() {
                return Err(StateError::invalid_state(
                    "connection",
                    connection_id,
                    format!("{} local actions still pending", pending.len()),
                ));
            }
        }
        let column = match kind {
            BaselineKind::Observed => "observed_commit",
            BaselineKind::Published => "published_commit",
            BaselineKind::Applied => "applied_commit",
        };
        let sql = format!(
            "UPDATE connections SET {column} = ?2, updated_at_ms = ?3 WHERE connection_id = ?1"
        );
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            &sql,
            params![
                connection_id.as_bytes().as_slice(),
                commit.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                schema::checked_i64(schema::now_ms())?,
            ],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownConnection(connection_id));
        }
        self.baseline(account, connection_id)
    }

    // ---------------------------------------------------------------
    // Outbox (account database)
    // ---------------------------------------------------------------

    /// Records a new durable intent. Entries always start as `Observed`.
    pub(crate) fn record_outbox(
        &mut self,
        account: AccountKey,
        entry: &OutboxEntry,
    ) -> SResult<OutboxEntry> {
        if entry.state != OutboxState::Observed {
            return Err(StateError::invalid_state(
                "outbox",
                entry.operation_id,
                "new entries start as Observed",
            ));
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO outbox
               (connection_id, operation_id, item_id, base_commit, base_json, observed_generation, intent_json, state,
                snapshot_id, object_ref_json, candidate_commit, candidate_head_json, expected_etag, retry_class,
                next_attempt_at_ms, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'observed', NULL, NULL, NULL, NULL, NULL, 'none', NULL, ?8, ?8)",
            params![
                entry.connection_id.as_bytes().as_slice(),
                entry.operation_id.as_bytes().as_slice(),
                entry.item_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                entry.base_commit.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                entry.base_json.clone(),
                schema::checked_i64(entry.observed_generation)?,
                c::to_json("intent_json", &entry.intent_json)?,
                now,
            ],
        )?;
        self.outbox_entry(account, entry.connection_id, entry.operation_id)?
            .ok_or_else(|| StateError::not_found("outbox", entry.operation_id))
    }

    pub(crate) fn record_observed_work(
        &mut self,
        account: AccountKey,
        item: Option<&ItemRecord>,
        mut entry: OutboxEntry,
        usn: Option<u64>,
    ) -> SResult<OutboxEntry> {
        let id = entry.item_id.ok_or_else(|| {
            StateError::invalid_state("outbox", entry.operation_id, "local work requires an item")
        })?;
        if item.is_some_and(|item| item.connection_id != entry.connection_id || item.item_id != id)
        {
            return Err(StateError::invalid_state(
                "outbox",
                entry.operation_id,
                "local item binding differs",
            ));
        }
        self.account_conn(account)?
            .execute_batch("SAVEPOINT observed_work")?;
        let result = (|| {
            if let Some(item) = item {
                self.upsert_item(account, item)?;
            }
            entry.observed_generation = self
                .bump_observation(account, entry.connection_id, id, usn)?
                .generation;
            self.record_outbox(account, &entry)
        })();
        match result {
            Ok(entry) => {
                self.account_conn(account)?
                    .execute_batch("RELEASE observed_work")?;
                Ok(entry)
            }
            Err(error) => {
                self.account_conn(account)?
                    .execute_batch("ROLLBACK TO observed_work; RELEASE observed_work")?;
                Err(error)
            }
        }
    }

    /// Replaces one still-uncaptured observed intent with a newer observation
    /// of the same item. The old row must still be `Observed` with no staged
    /// snapshot or uploaded payload; otherwise the caller must keep both
    /// generations and let the normal supersession rules decide.
    pub(crate) fn record_observed_work_replacing(
        &mut self,
        account: AccountKey,
        item: Option<&ItemRecord>,
        entry: OutboxEntry,
        usn: Option<u64>,
        replaced: OperationId,
    ) -> SResult<OutboxEntry> {
        self.account_conn(account)?
            .execute_batch("SAVEPOINT observed_work_replacing")?;
        let is_create = entry
            .intent_json
            .get("intent")
            .and_then(|value| value.as_str())
            == Some("create")
            || (entry.intent_json.get("intent").is_none()
                && entry.intent_json.get("parent_id").is_some()
                && entry.intent_json.get("name").is_some());
        let result = (|| {
            let deleted = self.account_conn(account)?.execute(
                "DELETE FROM outbox
                 WHERE connection_id = ?1 AND operation_id = ?2
                   AND state = 'observed' AND snapshot_id IS NULL AND object_ref_json IS NULL",
                params![
                    entry.connection_id.as_bytes().as_slice(),
                    replaced.as_bytes().as_slice()
                ],
            )?;
            if deleted != 1 {
                return Err(StateError::invalid_state(
                    "outbox",
                    replaced,
                    "the uncaptured intent being replaced changed first",
                ));
            }
            let mut entry = self.record_observed_work(account, item, entry, usn)?;
            if is_create {
                // A create must remain older than every later content
                // observation of the same item: applying a content intent
                // before its create has no namespace to attach to.
                self.account_conn(account)?.execute(
                    "UPDATE outbox SET observed_generation = 0
                     WHERE connection_id = ?1 AND operation_id = ?2",
                    params![
                        entry.connection_id.as_bytes().as_slice(),
                        entry.operation_id.as_bytes().as_slice()
                    ],
                )?;
                entry.observed_generation = 0;
            }
            Ok(entry)
        })();
        match result {
            Ok(entry) => {
                self.account_conn(account)?
                    .execute_batch("RELEASE observed_work_replacing")?;
                Ok(entry)
            }
            Err(error) => {
                self.account_conn(account)?.execute_batch(
                    "ROLLBACK TO observed_work_replacing; RELEASE observed_work_replacing",
                )?;
                Err(error)
            }
        }
    }

    pub(crate) fn update_observed_usn(
        &mut self,
        account: AccountKey,
        connection: ConnectionId,
        item: ItemId,
        generation: u64,
        usn: u64,
    ) -> SResult<bool> {
        Ok(self.account_conn(account)?.execute(
            "UPDATE local_observations SET observed_usn = ?4
             WHERE connection_id = ?1 AND item_id = ?2 AND generation = ?3",
            params![
                connection.as_bytes().as_slice(),
                item.as_bytes().as_slice(),
                schema::checked_i64(generation)?,
                schema::checked_i64(usn)?
            ],
        )? == 1)
    }

    pub(crate) fn outbox_entry(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> SResult<Option<OutboxEntry>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            &format!(
                "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE connection_id = ?1 AND operation_id = ?2"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                operation_id.as_bytes().as_slice()
            ],
            s::read_outbox,
        )
    }

    /// Records one entry's retry classification and deadline without
    /// advancing its state or touching any other evidence. Capture/upload
    /// failures happen before a legal state transition exists, so their
    /// retry scheduling is a separate durable write; the entry's state,
    /// snapshot, payload and candidate evidence are left exactly as they
    /// were.
    pub(crate) fn schedule_outbox_retry(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
        retry_class: RetryClass,
        next_attempt_at_ms: Option<u64>,
    ) -> SResult<OutboxEntry> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "UPDATE outbox SET retry_class = ?3, next_attempt_at_ms = ?4, updated_at_ms = ?5
             WHERE connection_id = ?1 AND operation_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                operation_id.as_bytes().as_slice(),
                s::retry_class_text(retry_class),
                next_attempt_at_ms.map(schema::checked_i64).transpose()?,
                now,
            ],
        )?;
        self.outbox_entry(account, connection_id, operation_id)?
            .ok_or_else(|| StateError::not_found("outbox", operation_id))
    }

    /// Drops one entry's parked retry classification and deadline in **any**
    /// durable outbox state, without advancing its state or touching any
    /// other evidence — the state-independent companion of
    /// [`Self::schedule_outbox_retry`] for a user-requested immediate retry,
    /// where no legal state transition (a `PublishUnknown` edge exists only
    /// out of `MetadataReady`) may keep the timer alive.
    pub(crate) fn clear_outbox_retry(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> SResult<OutboxEntry> {
        self.schedule_outbox_retry(account, connection_id, operation_id, RetryClass::None, None)
    }

    pub(crate) fn list_outbox(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        state: Option<OutboxState>,
        limit: u32,
    ) -> SResult<Vec<OutboxEntry>> {
        let conn = self.account_conn(account)?;
        match state {
            None => query_many(
                conn,
                &format!(
                    "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE connection_id = ?1 ORDER BY created_at_ms LIMIT ?2"
                ),
                params![connection_id.as_bytes().as_slice(), i64::from(limit)],
                s::read_outbox,
            ),
            Some(state) => query_many(
                conn,
                &format!(
                    "SELECT {OUTBOX_COLUMNS} FROM outbox WHERE connection_id = ?1 AND state = ?2 ORDER BY created_at_ms LIMIT ?3"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    s::outbox_state_text(state),
                    i64::from(limit)
                ],
                s::read_outbox,
            ),
        }
    }

    /// Active durable work only: every non-`Complete` outbox row of one
    /// connection, in the durable oldest-first `(created_at_ms, operation_id)`
    /// order the scheduling rounds drive them in. Completed history stays in
    /// the table for durability and is excluded in SQL — it is never scanned,
    /// deserialized or sorted by an active pass. `limit` caps the returned
    /// rows (`0` yields none); `u32::MAX` drains every active row, whose count
    /// is bounded by in-flight work rather than by retained history.
    /// Pinned to the `outbox_active_by_creation` index (migration 0006): the
    /// planner must not fall back to `outbox_work_page`, which reaches the
    /// active rows by scanning across the completed history first.
    pub(crate) fn list_active_outbox(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        limit: u32,
    ) -> SResult<Vec<OutboxEntry>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {OUTBOX_COLUMNS} FROM outbox INDEXED BY outbox_active_by_creation
                 WHERE connection_id = ?1 AND state <> 'complete'
                 ORDER BY created_at_ms, operation_id LIMIT ?2"
            ),
            params![connection_id.as_bytes().as_slice(), i64::from(limit)],
            s::read_outbox,
        )
    }

    /// Active durable work for one item, oldest first. The item filter stays
    /// in SQL so a local observation never deserializes another item's work.
    pub(crate) fn active_outbox_for_item(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        limit: u32,
    ) -> SResult<Vec<OutboxEntry>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {OUTBOX_COLUMNS} FROM outbox INDEXED BY outbox_active_by_creation
                 WHERE connection_id = ?1 AND item_id = ?2 AND state <> 'complete'
                 ORDER BY created_at_ms, operation_id LIMIT ?3"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice(),
                i64::from(limit)
            ],
            s::read_outbox,
        )
    }

    /// Unfinished outbox work with its durable creation timestamp, ordered
    /// oldest first. The timestamp is the activity start evidence; it is read
    /// from the row, never synthesized. Paging is keyset: `after` is a pure
    /// ordered position — a `(created_at_ms, native UUID blob)` tuple strictly
    /// before the returned rows — and need not name any stored row (merged
    /// projection derives nil/max UUID sentinels from its source ranks).
    /// `limit + 1` rows are read (see [`checked_page_limit`]) so the caller can
    /// detect overflow and fail closed instead of omitting work; the caller
    /// owns page truncation and the next cursor.
    pub(crate) fn list_outbox_rows(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> SResult<Vec<OutboxWorkRow>> {
        let probe = checked_page_limit(limit)?;
        let after_ms = after
            .map(|cursor| schema::checked_i64(cursor.created_at_ms))
            .transpose()?;
        let after_id = after.map(|cursor| cursor.work_id.as_bytes().to_vec());
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {OUTBOX_COLUMNS}, created_at_ms FROM outbox
                 WHERE connection_id = ?1 AND state <> 'complete'
                   AND (?2 IS NULL OR created_at_ms > ?2 OR (created_at_ms = ?2 AND operation_id > ?3))
                 ORDER BY created_at_ms, operation_id LIMIT ?4"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                after_ms,
                after_id,
                probe
            ],
            |row| {
                Ok(OutboxWorkRow {
                    entry: s::read_outbox(row)?,
                    created_at_ms: c::unsigned(row.get_ref(15)?, "outbox.created_at_ms")?,
                })
            },
        )
    }

    /// Unfinished journaled local actions with their durable creation
    /// timestamps, ordered oldest first (see [`Self::list_outbox_rows`] on
    /// paging and the `limit + 1` overflow probe). An action is unfinished
    /// until it has a durable outcome (`applied`/`recovered`); a `failed` row
    /// awaits its retry and must project with its recorded failure.
    pub(crate) fn list_action_rows(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> SResult<Vec<ActionWorkRow>> {
        let probe = checked_page_limit(limit)?;
        let after_ms = after
            .map(|cursor| schema::checked_i64(cursor.created_at_ms))
            .transpose()?;
        let after_id = after.map(|cursor| cursor.work_id.as_bytes().to_vec());
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {LOCAL_ACTION_COLUMNS}, created_at_ms FROM local_actions
                 WHERE connection_id = ?1 AND state IN ('pending', 'in_progress', 'failed', 'requeued')
                   AND (?2 IS NULL OR created_at_ms > ?2 OR (created_at_ms = ?2 AND action_id > ?3))
                 ORDER BY created_at_ms, action_id LIMIT ?4"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                after_ms,
                after_id,
                probe
            ],
            |row| {
                Ok(ActionWorkRow {
                    action: s::read_local_action(row)?,
                    created_at_ms: c::unsigned(row.get_ref(13)?, "local_actions.created_at_ms")?,
                })
            },
        )
    }

    /// Transfer journal rows still unfinished, with their durable creation
    /// timestamps, ordered oldest first (see [`Self::list_outbox_rows`] on
    /// paging and the `limit + 1` overflow probe). A `failed` transfer awaits
    /// its retry and must project with its recorded failure; a terminal update
    /// (`succeeded`/`cancelled`) retires it.
    pub(crate) fn list_transfer_rows(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        limit: u32,
    ) -> SResult<Vec<TransferWorkRow>> {
        let probe = checked_page_limit(limit)?;
        let after_ms = after
            .map(|cursor| schema::checked_i64(cursor.created_at_ms))
            .transpose()?;
        let after_id = after.map(|cursor| cursor.work_id.as_bytes().to_vec());
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT connection_id, transfer_id, operation_id, direction, version_id, range_start, range_end,
                        state, sdk_resume_json, logical_bytes, wire_bytes, created_at_ms
                 FROM transfers
                 WHERE connection_id = ?1 AND state IN ('pending', 'in_progress', 'failed')
                   AND (?2 IS NULL OR created_at_ms > ?2 OR (created_at_ms = ?2 AND transfer_id > ?3))
                 ORDER BY created_at_ms, transfer_id LIMIT ?4",
            params![
                connection_id.as_bytes().as_slice(),
                after_ms,
                after_id,
                probe
            ],
            |row| {
                Ok(TransferWorkRow {
                    transfer: s::read_transfer(row)?,
                    created_at_ms: c::unsigned(row.get_ref(11)?, "transfers.created_at_ms")?,
                })
            },
        )
    }

    /// The activity projection's projectable transfer window: the same
    /// unfinished rows and keyset order as [`Self::list_transfer_rows`], but
    /// an upload row whose operation still has an unfinished outbox entry is
    /// excluded **before** the limit — that row is the entry's own payload
    /// journal and projects with its entry, never as a companion row. Orphan
    /// rows (no operation, or their operation row is gone) and rows whose
    /// operation already finished are real leftover work and stay. Because
    /// the exclusion is part of the query, the caller's window is filled by
    /// rows it can actually project: hidden rows can neither occupy the page
    /// nor make the caller walk past them, so one bounded query answers. The
    /// continuation predicate is a row-value range bound (`(created_at_ms,
    /// transfer_id) > (?, ?)`) and the first page omits it entirely instead
    /// of carrying a disjunction the index cannot bound. `until` is the
    /// caller's **inclusive** upper bound — the merged page boundary the
    /// caller's other sources already prove — so a scan is capped at the
    /// page instead of walking the whole excluded companion suffix on every
    /// page; the same row-value bound keeps the range indexable.
    pub(crate) fn list_projectable_transfer_rows(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        after: Option<WorkPageCursor>,
        until: Option<WorkPageCursor>,
        limit: u32,
    ) -> SResult<Vec<TransferWorkRow>> {
        let probe = checked_page_limit(limit)?;
        let conn = self.account_conn(account)?;
        let read = |row: &rusqlite::Row<'_>| -> SResult<TransferWorkRow> {
            Ok(TransferWorkRow {
                transfer: s::read_transfer(row)?,
                created_at_ms: c::unsigned(row.get_ref(11)?, "transfers.created_at_ms")?,
            })
        };
        let rows = "SELECT connection_id, transfer_id, operation_id, direction, version_id, range_start, range_end,
                        state, sdk_resume_json, logical_bytes, wire_bytes, created_at_ms
                 FROM transfers
                 WHERE connection_id = ?1 AND state IN ('pending', 'in_progress', 'failed')
                   AND NOT (direction = 'upload' AND operation_id IS NOT NULL
                            AND EXISTS (SELECT 1 FROM outbox
                                        WHERE outbox.connection_id = ?1
                                          AND outbox.operation_id = transfers.operation_id
                                          AND outbox.state <> 'complete'))";
        match (after, until) {
            (Some(cursor), Some(bound)) => query_many(
                conn,
                &format!(
                    "{rows}
                       AND (created_at_ms, transfer_id) > (?2, ?3)
                       AND (created_at_ms, transfer_id) <= (?4, ?5)
                     ORDER BY created_at_ms, transfer_id LIMIT ?6"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    schema::checked_i64(cursor.created_at_ms)?,
                    cursor.work_id.as_bytes().to_vec(),
                    schema::checked_i64(bound.created_at_ms)?,
                    bound.work_id.as_bytes().to_vec(),
                    probe
                ],
                read,
            ),
            (Some(cursor), None) => query_many(
                conn,
                &format!(
                    "{rows}
                       AND (created_at_ms, transfer_id) > (?2, ?3)
                     ORDER BY created_at_ms, transfer_id LIMIT ?4"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    schema::checked_i64(cursor.created_at_ms)?,
                    cursor.work_id.as_bytes().to_vec(),
                    probe
                ],
                read,
            ),
            (None, Some(bound)) => query_many(
                conn,
                &format!(
                    "{rows}
                       AND (created_at_ms, transfer_id) <= (?2, ?3)
                     ORDER BY created_at_ms, transfer_id LIMIT ?4"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    schema::checked_i64(bound.created_at_ms)?,
                    bound.work_id.as_bytes().to_vec(),
                    probe
                ],
                read,
            ),
            (None, None) => query_many(
                conn,
                &format!(
                    "{rows}
                     ORDER BY created_at_ms, transfer_id LIMIT ?2"
                ),
                params![connection_id.as_bytes().as_slice(), probe],
                read,
            ),
        }
    }

    // ---------------------------------------------------------------
    // Work failures (account database)
    // ---------------------------------------------------------------

    /// Records the real failure classification and text captured at a failure
    /// site. The row is scoped to one work item and is deleted by the next
    /// durable state advance of that item, so its presence means the work is
    /// still unfinished and currently failed. Never store signed URLs, tokens
    /// or payloads here.
    pub(crate) fn record_work_error(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
        error_code: &str,
        error_detail: &str,
    ) -> SResult<()> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO work_errors (connection_id, work_kind, work_id, error_code, error_detail, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(connection_id, work_kind, work_id) DO UPDATE SET
               error_code = excluded.error_code, error_detail = excluded.error_detail,
               updated_at_ms = excluded.updated_at_ms",
            params![
                connection_id.as_bytes().as_slice(),
                s::work_error_kind_text(kind),
                work_id.as_bytes().as_slice(),
                error_code,
                error_detail,
                now,
            ],
        )?;
        Ok(())
    }

    /// Deletes one recorded work failure. Durable state advances clear it
    /// transactionally on their own; this is the explicit clear for callers
    /// that resolve a failure without a state change.
    pub(crate) fn clear_work_error(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
    ) -> SResult<()> {
        let conn = self.account_conn(account)?;
        clear_work_error_conn(conn, connection_id, kind, work_id)
    }

    /// The recorded failure of one work item, if it is currently failed. This
    /// is a bounded point lookup: bulk projection only resolves errors for the
    /// rows on its current page, never the whole error table.
    pub(crate) fn work_error(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        kind: WorkErrorKind,
        work_id: uuid::Uuid,
    ) -> SResult<Option<WorkErrorRow>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, work_kind, work_id, error_code, error_detail, updated_at_ms FROM work_errors
             WHERE connection_id = ?1 AND work_kind = ?2 AND work_id = ?3",
            params![
                connection_id.as_bytes().as_slice(),
                s::work_error_kind_text(kind),
                work_id.as_bytes().as_slice(),
            ],
            s::read_work_error,
        )
    }

    pub(crate) fn work_counts(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<ConnectionWorkCounts> {
        let conn = self.account_conn(account)?;
        let counts = conn.query_row(
            "SELECT
               (SELECT COUNT(DISTINCT o.item_id) FROM outbox o
                  JOIN items i ON i.connection_id = o.connection_id AND i.item_id = o.item_id
                  WHERE o.connection_id = ?1 AND o.state <> 'complete' AND i.kind = 'file')
               + (SELECT COUNT(*) FROM path_agreements p
                  WHERE p.connection_id = ?1 AND p.pending_operation_id IS NOT NULL),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.dirty = 1 AND i.kind = 'file'),
               (SELECT COUNT(*) FROM conflicts c
                  JOIN items i ON i.connection_id = c.connection_id AND i.item_id = c.item_id
                  WHERE c.connection_id = ?1 AND c.resolution_state = 'unresolved' AND i.kind = 'file')",
            params![connection_id.as_bytes().as_slice()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
        )?;
        let convert = |value| {
            u32::try_from(value).map_err(|_| {
                StateError::invalid_state(
                    "connection",
                    connection_id,
                    "health count exceeds the protocol counter",
                )
            })
        };
        Ok(ConnectionWorkCounts {
            pending_files: convert(counts.0)?,
            dirty_files: convert(counts.1)?,
            conflict_files: convert(counts.2)?,
        })
    }

    pub(crate) fn reconciliation_work(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        now_ms: u64,
    ) -> SResult<ReconciliationWork> {
        let now_ms = schema::checked_i64(now_ms)?;
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT e.head_refresh_generation,
                    e.pending_head_refresh = 1
                    OR c.observed_commit IS NOT c.applied_commit
                    OR EXISTS (
                        SELECT 1 FROM outbox o WHERE o.connection_id = e.connection_id
                        AND o.state <> 'complete'
                        AND o.retry_class NOT IN ('needs_user', 'needs_auth')
                        AND (o.retry_class = 'none' OR o.next_attempt_at_ms IS NULL OR o.next_attempt_at_ms <= ?2)
                    )
                    OR EXISTS (
                        SELECT 1 FROM local_actions a WHERE a.connection_id = e.connection_id AND a.state = 'pending'
                    )
                    OR EXISTS (
                        SELECT 1 FROM path_agreements p WHERE p.connection_id = e.connection_id
                        AND p.pending_operation_id IS NOT NULL
                    )
             FROM event_cursors e JOIN connections c ON c.connection_id = e.connection_id
             WHERE e.connection_id = ?1",
            params![connection_id.as_bytes().as_slice(), now_ms],
            |row| Ok(ReconciliationWork {
                head_refresh_generation: c::unsigned(row.get_ref(0)?, "head_refresh_generation")?,
                ready: c::boolean(row.get_ref(1)?, "reconciliation_ready")?,
            }),
        )?.ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn storage_counts(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<ConnectionStorageCounts> {
        let conn = self.account_conn(account)?;
        let counts = conn.query_row(
            "SELECT
               (SELECT COALESCE(SUM(s.size), 0) FROM outbox o
                  JOIN snapshots s ON s.connection_id = o.connection_id AND s.snapshot_id = o.snapshot_id
                  WHERE o.connection_id = ?1 AND o.state NOT IN ('published', 'local_apply_pending', 'complete')),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.pin_requested = 1 AND l.pin_complete = 1 AND i.kind = 'file'),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.pin_requested = 1 AND i.kind = 'file')",
            params![connection_id.as_bytes().as_slice()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
        )?;
        let convert = |value| {
            u32::try_from(value).map_err(|_| {
                StateError::invalid_state(
                    "connection",
                    connection_id,
                    "pin count exceeds the protocol counter",
                )
            })
        };
        Ok(ConnectionStorageCounts {
            pending_upload_bytes: u64::try_from(counts.0).map_err(|_| {
                StateError::invalid_state(
                    "connection",
                    connection_id,
                    "negative pending upload bytes",
                )
            })?,
            pinned_files: convert(counts.1)?,
            pin_requests: convert(counts.2)?,
        })
    }

    /// Reads work and storage aggregates from one SQLite statement snapshot.
    /// Separate autocommit SELECTs can otherwise combine pre-upload file work
    /// with post-snapshot upload bytes when the primary worker commits between
    /// them. The six scalar subqueries share this statement's one read view.
    pub(crate) fn aggregate_counts(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<(ConnectionWorkCounts, ConnectionStorageCounts)> {
        let conn = self.account_conn(account)?;
        let counts = conn.query_row(
            "SELECT
               (SELECT COUNT(DISTINCT o.item_id) FROM outbox o
                  JOIN items i ON i.connection_id = o.connection_id AND i.item_id = o.item_id
                  WHERE o.connection_id = ?1 AND o.state <> 'complete' AND i.kind = 'file')
               + (SELECT COUNT(*) FROM path_agreements p
                  WHERE p.connection_id = ?1 AND p.pending_operation_id IS NOT NULL),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.dirty = 1 AND i.kind = 'file'),
               (SELECT COUNT(*) FROM conflicts c
                  JOIN items i ON i.connection_id = c.connection_id AND i.item_id = c.item_id
                  WHERE c.connection_id = ?1 AND c.resolution_state = 'unresolved' AND i.kind = 'file'),
               (SELECT COALESCE(SUM(s.size), 0) FROM outbox o
                  JOIN snapshots s ON s.connection_id = o.connection_id AND s.snapshot_id = o.snapshot_id
                  WHERE o.connection_id = ?1 AND o.state NOT IN ('published', 'local_apply_pending', 'complete')),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.pin_requested = 1 AND l.pin_complete = 1 AND i.kind = 'file'),
               (SELECT COUNT(*) FROM local_observations l
                  JOIN items i ON i.connection_id = l.connection_id AND i.item_id = l.item_id
                  WHERE l.connection_id = ?1 AND l.pin_requested = 1 AND i.kind = 'file')",
            params![connection_id.as_bytes().as_slice()],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )?;
        let convert = |value| {
            u32::try_from(value).map_err(|_| {
                StateError::invalid_state(
                    "connection",
                    connection_id,
                    "health count exceeds the protocol counter",
                )
            })
        };
        Ok((
            ConnectionWorkCounts {
                pending_files: convert(counts.0)?,
                dirty_files: convert(counts.1)?,
                conflict_files: convert(counts.2)?,
            },
            ConnectionStorageCounts {
                pending_upload_bytes: u64::try_from(counts.3).map_err(|_| {
                    StateError::invalid_state(
                        "connection",
                        connection_id,
                        "negative pending upload bytes",
                    )
                })?,
                pinned_files: convert(counts.4)?,
                pin_requests: convert(counts.5)?,
            },
        ))
    }

    /// Applies one durable outbox state transition with its evidence. Snapshot
    /// evidence must be a `Ready` snapshot; `PublishUnknown` records the
    /// uncertainty and is resolved by reconciliation, never blind replay.
    pub(crate) fn transition_outbox(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
        transition: OutboxTransition,
    ) -> SResult<OutboxEntry> {
        let entry = self
            .outbox_entry(account, connection_id, operation_id)?
            .ok_or_else(|| StateError::not_found("outbox", operation_id))?;
        let target = transition.target();
        if !entry.state.can_transition_to(target) {
            return Err(StateError::IllegalOutboxTransition {
                from: entry.state,
                to: target,
            });
        }
        let (
            mut snapshot_id,
            mut object_ref,
            mut candidate_commit,
            mut candidate_head,
            mut etag,
            mut retry,
            mut next_attempt,
        ) = (
            entry.snapshot_id,
            entry.object_ref.clone(),
            entry.candidate_commit,
            entry.candidate_head_json.clone(),
            entry.expected_etag.clone(),
            RetryClass::None,
            entry.next_attempt_at_ms,
        );
        match &transition {
            OutboxTransition::SnapshotReady { snapshot_id: id }
            | OutboxTransition::Rebased { snapshot_id: id }
            | OutboxTransition::Recaptured { snapshot_id: id } => {
                let snapshot = self
                    .snapshot(account, connection_id, *id)?
                    .ok_or_else(|| StateError::not_found("snapshot", *id))?;
                if snapshot.status != SnapshotStatus::Ready {
                    return Err(StateError::invalid_state(
                        "snapshot",
                        *id,
                        "snapshot is not Ready",
                    ));
                }
                // A new snapshot invalidates earlier payload/commit evidence:
                // the operation restarts from a coherent capture.
                snapshot_id = Some(*id);
                object_ref = None;
                candidate_commit = None;
                candidate_head = None;
                etag = None;
                retry = RetryClass::None;
                next_attempt = None;
            }
            OutboxTransition::PayloadReady { object_ref: object } => {
                object_ref = Some(object.clone());
            }
            OutboxTransition::MetadataReady {
                candidate_commit: commit,
                candidate_head_json: head,
                expected_etag: tag,
            } => {
                candidate_commit = Some(*commit);
                candidate_head = Some(head.clone());
                etag = Some(tag.clone());
            }
            OutboxTransition::PublishUnknown {
                retry_class,
                next_attempt_at_ms,
            } => {
                retry = *retry_class;
                next_attempt = *next_attempt_at_ms;
            }
            OutboxTransition::Published | OutboxTransition::LocalApplyPending => {}
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        // The state advance and its error clearing are one durable step: a
        // page projection can never observe a new state with a stale failure.
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE outbox SET state = ?3, snapshot_id = ?4, object_ref_json = ?5, candidate_commit = ?6,
                    candidate_head_json = ?7, expected_etag = ?8, retry_class = ?9, next_attempt_at_ms = ?10,
                    updated_at_ms = ?11
             WHERE connection_id = ?1 AND operation_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                operation_id.as_bytes().as_slice(),
                s::outbox_state_text(target),
                snapshot_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                object_ref.as_ref().map(|r| c::to_json("object_ref_json", r)).transpose()?,
                candidate_commit.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                candidate_head.as_ref().map(|v| v.to_string()),
                etag,
                s::retry_class_text(retry),
                next_attempt.map(schema::checked_i64).transpose()?,
                now,
            ],
        )?;
        clear_work_error_conn(
            &tx,
            connection_id,
            WorkErrorKind::Outbox,
            *operation_id.as_uuid(),
        )?;
        // HF Drive patch: an admitted retry supersedes the previous
        // attempt's transfer-journal failure as well — a bind-only retry
        // writes no transfer update at all, so clearing only there would
        // show the previous `Failed` throughout an active retry. Work that
        // stays parked on a user/auth action keeps its errors: its
        // classification is the point, not a stale attempt's.
        if !matches!(retry, RetryClass::NeedsUser | RetryClass::NeedsAuth) {
            clear_attempt_errors_conn(&tx, connection_id, operation_id)?;
        }
        tx.commit()?;
        self.outbox_entry(account, connection_id, operation_id)?
            .ok_or_else(|| StateError::not_found("outbox", operation_id))
    }

    /// Completes the local side of an operation. The item's dirty flag is
    /// cleared only when the observed generation still matches; a newer local
    /// generation stays dirty for its own operation and the outcome is
    /// [`CompletionOutcome::CompletedWithNewerGeneration`].
    ///
    /// The outbox completion, the generation-guarded dirty clear and the bound
    /// capture's retirement to `Consumed` commit in one transaction.
    pub(crate) fn complete_outbox(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> SResult<CompletionOutcome> {
        self.complete_outbox_impl(account, connection_id, operation_id, false)
    }

    /// Completes a delete whose local item was proven present by the caller.
    /// Only Observed/Published/LocalApplyPending delete intents qualify; a
    /// content/move/create intent can never use this convergence shortcut.
    pub(crate) fn complete_abandoned_delete(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> SResult<CompletionOutcome> {
        self.complete_outbox_impl(account, connection_id, operation_id, true)
    }

    fn complete_outbox_impl(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
        abandoned_delete: bool,
    ) -> SResult<CompletionOutcome> {
        let entry = self
            .outbox_entry(account, connection_id, operation_id)?
            .ok_or_else(|| StateError::not_found("outbox", operation_id))?;
        let allowed = if abandoned_delete {
            matches!(
                entry.state,
                OutboxState::Observed | OutboxState::Published | OutboxState::LocalApplyPending
            ) && entry.item_id.is_some_and(|item_id| {
                entry
                    .intent_json
                    .get("intent")
                    .and_then(serde_json::Value::as_str)
                    == Some("delete")
                    && entry
                        .intent_json
                        .get("item_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|value| value.parse::<uuid::Uuid>().ok())
                        == Some(*item_id.as_uuid())
            })
        } else {
            entry.state.can_transition_to(OutboxState::Complete)
        };
        if !allowed {
            return Err(StateError::IllegalOutboxTransition {
                from: entry.state,
                to: OutboxState::Complete,
            });
        }
        let now = schema::checked_i64(schema::now_ms())?;
        // The outbox completion, the generation-guarded dirty clearing and the
        // bound capture's retirement are **one** transaction: the row update is
        // conditioned inside the transaction on the observed generation so a
        // generation observed between any two statements can never race the
        // dirty clear, and a crash can never leave a completed entry with its
        // item still dirty (or a retired capture while the entry is unfinished).
        // The bound capture reaches `Consumed` here, after its consumer's
        // durable completion; `Released` is only ever set later, when a finished
        // capture's bytes are physically gone. Neither state deletes bytes.
        let completion = {
            let conn = self.account_conn(account)?;
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "UPDATE outbox SET state = 'complete', updated_at_ms = ?3 WHERE connection_id = ?1 AND operation_id = ?2",
                params![connection_id.as_bytes().as_slice(), operation_id.as_bytes().as_slice(), now],
            )?;
            clear_work_error_conn(
                &tx,
                connection_id,
                WorkErrorKind::Outbox,
                *operation_id.as_uuid(),
            )?;
            let completion = match entry.item_id {
                Some(item_id) => {
                    // Guarded inside the transaction: the row is read and
                    // cleared only when its persisted generation still matches
                    // the completed operation's captured generation, so a
                    // generation observed between any two statements can never
                    // race the clear.
                    let current_generation: Result<i64, rusqlite::Error> = tx.query_row(
                        "SELECT generation FROM local_observations
                         WHERE connection_id = ?1 AND item_id = ?2",
                        params![
                            connection_id.as_bytes().as_slice(),
                            item_id.as_bytes().as_slice()
                        ],
                        |row| row.get(0),
                    );
                    match current_generation {
                        Ok(current_generation)
                            if current_generation >= 0
                                && current_generation as u64 == entry.observed_generation =>
                        {
                            tx.execute(
                                "UPDATE local_observations SET dirty = 0
                                  WHERE connection_id = ?1 AND item_id = ?2 AND generation = ?3",
                                params![
                                    connection_id.as_bytes().as_slice(),
                                    item_id.as_bytes().as_slice(),
                                    current_generation,
                                ],
                            )?;
                            CompletionOutcome::Completed {
                                generation: entry.observed_generation,
                            }
                        }
                        Ok(current_generation) => {
                            let current_generation =
                                u64::try_from(current_generation).map_err(|_| {
                                    StateError::invalid_state(
                                        "local_observations",
                                        item_id,
                                        "negative generation",
                                    )
                                })?;
                            // Preserved outcome: the entry is complete, the
                            // newer local generation stays dirty for its own
                            // operation.
                            CompletionOutcome::CompletedWithNewerGeneration {
                                operation_generation: entry.observed_generation,
                                current_generation,
                            }
                        }
                        // No observation row: nothing local stays dirty.
                        Err(rusqlite::Error::QueryReturnedNoRows) => CompletionOutcome::Completed {
                            generation: entry.observed_generation,
                        },
                        Err(error) => return Err(error.into()),
                    }
                }
                None => CompletionOutcome::Completed {
                    generation: entry.observed_generation,
                },
            };
            // The bound capture (by snapshot id or operation binding) retires
            // to `Consumed` only when no *other* unfinished work still
            // references it (this entry's row is already `complete` in this
            // transaction). Rows stay; bytes stay.
            tx.execute(
                "UPDATE snapshots SET status = 'consumed', updated_at_ms = ?3
                  WHERE connection_id = ?1 AND status = 'ready'
                    AND (snapshot_id = ?2 OR operation_id = ?4)
                    AND NOT EXISTS (
                        SELECT 1 FROM outbox o
                         WHERE o.connection_id = snapshots.connection_id
                           AND (o.snapshot_id = snapshots.snapshot_id OR o.operation_id = snapshots.operation_id)
                           AND o.state != 'complete'
                    )",
                params![
                    connection_id.as_bytes().as_slice(),
                    entry.snapshot_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                    now,
                    operation_id.as_bytes().as_slice(),
                ],
            )?;
            tx.commit()?;
            completion
        };
        Ok(completion)
    }

    // ---------------------------------------------------------------
    // Snapshots (account database)
    // ---------------------------------------------------------------

    pub(crate) fn begin_snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        path: &Path,
    ) -> SResult<SnapshotRecord> {
        let text = path
            .to_str()
            .ok_or_else(|| StateError::NonUtf8Path(path.to_owned()))?;
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO snapshots (connection_id, snapshot_id, path, size, sha256, status, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, NULL, NULL, 'capturing', ?4, ?4)",
            params![connection_id.as_bytes().as_slice(), snapshot_id.as_bytes().as_slice(), text, now],
        )?;
        self.snapshot(account, connection_id, snapshot_id)?
            .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))
    }

    /// Binds an in-flight capture to the outbox operation it serves. `begin_snapshot`
    /// is unchanged: the binding is a separate explicit step taken by the
    /// capture site once its operation id is known. A capture serves exactly
    /// one operation; re-binding the same operation is idempotent, while
    /// re-binding a different operation is refused.
    pub(crate) fn bind_snapshot_operation(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        operation_id: OperationId,
    ) -> SResult<()> {
        let snapshot = self
            .snapshot(account, connection_id, snapshot_id)?
            .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))?;
        match snapshot.operation_id {
            Some(bound) if bound != operation_id => {
                return Err(StateError::invalid_state(
                    "snapshot",
                    snapshot_id,
                    format!("capture is already bound to operation {bound}"),
                ));
            }
            Some(_) => return Ok(()),
            None => {}
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE snapshots SET operation_id = ?3, updated_at_ms = ?4
             WHERE connection_id = ?1 AND snapshot_id = ?2 AND operation_id IS NULL",
            params![
                connection_id.as_bytes().as_slice(),
                snapshot_id.as_bytes().as_slice(),
                operation_id.as_bytes().as_slice(),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("snapshot", snapshot_id));
        }
        Ok(())
    }

    pub(crate) fn complete_snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        size: u64,
        sha256: Sha256Digest,
    ) -> SResult<SnapshotRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE snapshots SET size = ?3, sha256 = ?4, status = 'ready', updated_at_ms = ?5
             WHERE connection_id = ?1 AND snapshot_id = ?2 AND status = 'capturing'",
            params![
                connection_id.as_bytes().as_slice(),
                snapshot_id.as_bytes().as_slice(),
                schema::checked_i64(size)?,
                sha256.as_bytes().as_slice(),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::invalid_state(
                "snapshot",
                snapshot_id,
                "snapshot is not capturing or does not exist",
            ));
        }
        self.snapshot(account, connection_id, snapshot_id)?
            .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))
    }

    /// Capture-lifecycle status set. Retirement targets (`Consumed`,
    /// `Released`) always go through the guarded `retire_snapshot` — unfinished
    /// consumers block them and rows are never deleted — so no caller can
    /// bypass those rules here. A retired capture never returns to a live
    /// state.
    pub(crate) fn set_snapshot_status(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        status: SnapshotStatus,
    ) -> SResult<SnapshotRecord> {
        match status {
            SnapshotStatus::Consumed | SnapshotStatus::Released => {
                self.retire_snapshot(account, connection_id, snapshot_id, status)
            }
            SnapshotStatus::Capturing | SnapshotStatus::Ready => {
                let snapshot = self
                    .snapshot(account, connection_id, snapshot_id)?
                    .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))?;
                if matches!(
                    snapshot.status,
                    SnapshotStatus::Consumed | SnapshotStatus::Released
                ) {
                    return Err(StateError::invalid_state(
                        "snapshot",
                        snapshot_id,
                        "a retired capture never returns to a live state",
                    ));
                }
                let now = schema::checked_i64(schema::now_ms())?;
                let conn = self.account_conn(account)?;
                let changed = conn.execute(
                    "UPDATE snapshots SET status = ?3, updated_at_ms = ?4 WHERE connection_id = ?1 AND snapshot_id = ?2",
                    params![
                        connection_id.as_bytes().as_slice(),
                        snapshot_id.as_bytes().as_slice(),
                        s::snapshot_status_text(status),
                        now
                    ],
                )?;
                if changed == 0 {
                    return Err(StateError::not_found("snapshot", snapshot_id));
                }
                self.snapshot(account, connection_id, snapshot_id)?
                    .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))
            }
        }
    }

    pub(crate) fn snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> SResult<Option<SnapshotRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, snapshot_id, path, size, sha256, status, operation_id FROM snapshots
             WHERE connection_id = ?1 AND snapshot_id = ?2",
            params![connection_id.as_bytes().as_slice(), snapshot_id.as_bytes().as_slice()],
            s::read_snapshot,
        )
    }

    pub(crate) fn list_snapshots(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<SnapshotRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT connection_id, snapshot_id, path, size, sha256, status, operation_id FROM snapshots
             WHERE connection_id = ?1 ORDER BY created_at_ms",
            params![connection_id.as_bytes().as_slice()],
            s::read_snapshot,
        )
    }

    /// Staged captures (`Capturing`/`Ready`) that **unfinished** work for
    /// `item_id` still references as its payload source (via the outbox
    /// entry's snapshot binding or the capture's operation binding).
    ///
    /// Scope is exactly the requested item: unrelated retained captures and
    /// captures whose consumer already finished never block anything here,
    /// and an empty result means the item has no staged-snapshot dependency.
    pub(crate) fn snapshot_dependencies(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> SResult<Vec<SnapshotRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT s.connection_id, s.snapshot_id, s.path, s.size, s.sha256, s.status, s.operation_id
               FROM snapshots s
              WHERE s.connection_id = ?1
                AND s.status IN ('capturing', 'ready')
                AND EXISTS (
                    SELECT 1 FROM outbox o
                     WHERE o.connection_id = s.connection_id
                       AND o.item_id = ?2
                       AND o.state != 'complete'
                       AND (o.snapshot_id = s.snapshot_id OR o.operation_id = s.operation_id)
                )
              ORDER BY s.created_at_ms",
            params![connection_id.as_bytes().as_slice(), item_id.as_bytes().as_slice()],
            s::read_snapshot,
        )
    }

    /// True when unfinished outbox work still references this capture as its
    /// payload source. Retirement is refused while this holds: a capture is
    /// only retired **after** every durable consumer has finished.
    fn snapshot_has_unfinished_consumers(
        conn: &Connection,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> SResult<bool> {
        let unfinished: i64 = conn.query_row(
            "SELECT COUNT(*) FROM snapshots s JOIN outbox o
               ON o.connection_id = s.connection_id
              AND (o.snapshot_id = s.snapshot_id OR o.operation_id = s.operation_id)
             WHERE s.connection_id = ?1 AND s.snapshot_id = ?2 AND o.state != 'complete'",
            params![
                connection_id.as_bytes().as_slice(),
                snapshot_id.as_bytes().as_slice()
            ],
            |row| row.get(0),
        )?;
        Ok(unfinished > 0)
    }

    /// Retires a finished capture to `Consumed`. Allowed only once no
    /// unfinished work references it (the durable consumer must have
    /// finished) and only from `Ready`; the transition is idempotent for a
    /// capture that is already retired. **The staged bytes are never deleted
    /// here**: the state layer records retirement only.
    pub(crate) fn retire_snapshot_consumed(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> SResult<SnapshotRecord> {
        self.retire_snapshot(
            account,
            connection_id,
            snapshot_id,
            SnapshotStatus::Consumed,
        )
    }

    /// Records that a retired capture's staged bytes are physically gone.
    /// `Released` is reached from `Consumed` (or from `Ready` for a capture
    /// that was never consumed), never backwards, and — like [`Self::retire_snapshot_consumed`]
    /// — never deletes anything itself.
    pub(crate) fn retire_snapshot_released(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
    ) -> SResult<SnapshotRecord> {
        self.retire_snapshot(
            account,
            connection_id,
            snapshot_id,
            SnapshotStatus::Released,
        )
    }

    fn retire_snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        snapshot_id: SnapshotId,
        target: SnapshotStatus,
    ) -> SResult<SnapshotRecord> {
        let snapshot = self
            .snapshot(account, connection_id, snapshot_id)?
            .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))?;
        match snapshot.status {
            // Idempotent: a finished retirement never changes again, and the
            // ladder is monotonic (`released` never goes back).
            current if current == target => return Ok(snapshot),
            SnapshotStatus::Released => return Ok(snapshot),
            SnapshotStatus::Capturing => {
                return Err(StateError::invalid_state(
                    "snapshot",
                    snapshot_id,
                    "capture is still in flight",
                ));
            }
            SnapshotStatus::Ready | SnapshotStatus::Consumed => {}
        }
        // `Ready -> Released` is only for a capture whose staged bytes were
        // cleaned up without a consumer ever finishing with it; `Consumed ->
        // Released` is the normal path. Every allowed step needs the capture
        // to be free of unfinished consumers, and no step deletes bytes.
        let now = schema::checked_i64(schema::now_ms())?;
        {
            let conn = self.account_conn(account)?;
            if Self::snapshot_has_unfinished_consumers(conn, connection_id, snapshot_id)? {
                return Err(StateError::invalid_state(
                    "snapshot",
                    snapshot_id,
                    "unfinished work still references this capture",
                ));
            }
            conn.execute(
                "UPDATE snapshots SET status = ?3, updated_at_ms = ?4
                  WHERE connection_id = ?1 AND snapshot_id = ?2",
                params![
                    connection_id.as_bytes().as_slice(),
                    snapshot_id.as_bytes().as_slice(),
                    s::snapshot_status_text(target),
                    now,
                ],
            )?;
        }
        self.snapshot(account, connection_id, snapshot_id)?
            .ok_or_else(|| StateError::not_found("snapshot", snapshot_id))
    }

    // ---------------------------------------------------------------
    // Transfers (account database)
    // ---------------------------------------------------------------

    pub(crate) fn record_transfer(
        &mut self,
        account: AccountKey,
        transfer: &TransferRecord,
    ) -> SResult<TransferRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO transfers
               (connection_id, transfer_id, operation_id, direction, version_id, range_start, range_end, state,
                sdk_resume_json, logical_bytes, wire_bytes, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
            params![
                transfer.connection_id.as_bytes().as_slice(),
                transfer.transfer_id.as_bytes().as_slice(),
                transfer.operation_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                s::direction_text(transfer.direction),
                transfer.version_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                transfer.range_start.map(schema::checked_i64).transpose()?,
                transfer.range_end.map(schema::checked_i64).transpose()?,
                s::transfer_state_text(transfer.state),
                transfer.sdk_resume_json.as_ref().map(|v| v.to_string()),
                schema::checked_i64(transfer.logical_bytes)?,
                schema::checked_i64(transfer.wire_bytes)?,
                now,
            ],
        )?;
        self.transfer(account, transfer.connection_id, transfer.transfer_id)?
            .ok_or_else(|| StateError::not_found("transfer", transfer.transfer_id))
    }

    /// Test seam: the next `update_transfer` fails, whatever it carries.
    pub(crate) fn fail_next_transfer_journal(&mut self) -> SResult<()> {
        self.fail_next_transfer_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Test seam: the next `update_transfer` that carries a crossed ingestion
    /// checkpoint fails; capture evidence and live progress persists land
    /// normally. One-shot. "The next write" cannot target the checkpoint
    /// handoff write — the ingest's own progress persists are writes too —
    /// so this pins the failure to the write that actually carries the
    /// checkpoint and can be armed before the flow starts.
    pub(crate) fn fail_next_ingested_checkpoint_journal(&mut self) -> SResult<()> {
        self.fail_next_ingested_checkpoint_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Clear a freshly admitted attempt's stale errors as a unit: the
    /// owning operation's outbox failure and its transfer rows' journal
    /// failures. Dispatch admits a retry without any transition or progress
    /// write (a bind-only retry writes neither), so this is where the
    /// previous attempt's `Failed` retires.
    pub(crate) fn clear_admitted_attempt_errors(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        operation_id: OperationId,
    ) -> SResult<()> {
        let conn = self.account_conn(account)?;
        let tx = conn.unchecked_transaction()?;
        clear_attempt_errors_conn(&tx, connection_id, operation_id)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn update_transfer(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        transfer_id: TransferId,
        update: TransferUpdate<'_>,
    ) -> SResult<TransferRecord> {
        let TransferUpdate {
            state,
            logical_bytes,
            wire_bytes,
            sdk_resume_json,
        } = update;
        // Test seam: the armed failure lands here — the exact journal write
        // (the ingestion checkpoint / progress persist), never a poll window.
        if self
            .fail_next_transfer_write
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(StateError::invalid_state(
                "transfer",
                transfer_id,
                "injected transfer-journal write failure (test seam)",
            ));
        }
        // Test seam: only the write carrying the crossed ingestion checkpoint
        // fails; capture evidence and progress persists land normally. The
        // flag disarms on its first match, so a later attempt is clean.
        if self
            .fail_next_ingested_checkpoint_write
            .load(std::sync::atomic::Ordering::SeqCst)
            && sdk_resume_json
                .and_then(|value| value.get("ingested"))
                .is_some_and(|value| !value.is_null())
        {
            self.fail_next_ingested_checkpoint_write
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return Err(StateError::invalid_state(
                "transfer",
                transfer_id,
                "injected ingestion-checkpoint journal write failure (test seam)",
            ));
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        // The state change and its error clearing are one durable step: a
        // page projection can never observe a new state with a stale failure.
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE transfers SET state = ?3, logical_bytes = ?4, wire_bytes = ?5, sdk_resume_json = ?6, updated_at_ms = ?7
             WHERE connection_id = ?1 AND transfer_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                transfer_id.as_bytes().as_slice(),
                s::transfer_state_text(state),
                schema::checked_i64(logical_bytes)?,
                schema::checked_i64(wire_bytes)?,
                sdk_resume_json.map(|v| v.to_string()),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("transfer", transfer_id));
        }
        clear_work_error_conn(
            &tx,
            connection_id,
            WorkErrorKind::Transfer,
            *transfer_id.as_uuid(),
        )?;
        // HF Drive patch: a resumed upload attempt's durable progress
        // supersedes the *previous attempt's* failure — this transfer row is
        // the attempt's journal, so the owning operation's upload-attempt
        // error clears with it, and the activity projection stops marking
        // the row Failed until a payload binding. Genuinely parked work
        // keeps its classification: a row waiting on a user/auth action is
        // not an upload attempt resuming.
        if matches!(state, TransferState::Pending | TransferState::InProgress) {
            let owner = query_optional(
                &tx,
                "SELECT operation_id FROM transfers WHERE connection_id = ?1 AND transfer_id = ?2",
                params![
                    connection_id.as_bytes().as_slice(),
                    transfer_id.as_bytes().as_slice()
                ],
                |row| c::operation_id_opt(row.get_ref(0)?),
            )?
            .flatten();
            if let Some(operation_id) = owner {
                let parked = query_optional(
                    &tx,
                    "SELECT retry_class FROM outbox WHERE connection_id = ?1 AND operation_id = ?2",
                    params![
                        connection_id.as_bytes().as_slice(),
                        operation_id.as_bytes().as_slice()
                    ],
                    |row| c::text(row.get_ref(0)?, "outbox.retry_class"),
                )?
                .is_some_and(|class| {
                    class == s::retry_class_text(RetryClass::NeedsUser)
                        || class == s::retry_class_text(RetryClass::NeedsAuth)
                });
                if !parked {
                    clear_work_error_conn(
                        &tx,
                        connection_id,
                        WorkErrorKind::Outbox,
                        *operation_id.as_uuid(),
                    )?;
                }
            }
        }
        tx.commit()?;
        self.transfer(account, connection_id, transfer_id)?
            .ok_or_else(|| StateError::not_found("transfer", transfer_id))
    }

    pub(crate) fn transfer(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        transfer_id: TransferId,
    ) -> SResult<Option<TransferRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, transfer_id, operation_id, direction, version_id, range_start, range_end, state,
                    sdk_resume_json, logical_bytes, wire_bytes
             FROM transfers WHERE connection_id = ?1 AND transfer_id = ?2",
            params![connection_id.as_bytes().as_slice(), transfer_id.as_bytes().as_slice()],
            s::read_transfer,
        )
    }

    // ---------------------------------------------------------------
    // Commits and retained ancestry (account database)
    // ---------------------------------------------------------------

    pub(crate) fn record_commit(
        &mut self,
        account: AccountKey,
        commit: &CommitRecord,
    ) -> SResult<CommitRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO commits (connection_id, commit_id, parent_id, catalog_root, operation_ids_json, status, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                commit.connection_id.as_bytes().as_slice(),
                commit.commit_id.as_bytes().as_slice(),
                commit.parent_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                commit.catalog_root.map(|d| *d.as_bytes()).map(|b| b.to_vec()),
                c::to_json("operation_ids_json", &commit.operation_ids)?,
                s::commit_status_text(commit.status),
                now,
            ],
        )?;
        self.commit(account, commit.connection_id, commit.commit_id)?
            .ok_or_else(|| StateError::not_found("commit", commit.commit_id))
    }

    pub(crate) fn set_commit_status(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        commit_id: CommitId,
        status: CommitStatus,
    ) -> SResult<CommitRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE commits SET status = ?3, updated_at_ms = ?4 WHERE connection_id = ?1 AND commit_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                commit_id.as_bytes().as_slice(),
                s::commit_status_text(status),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("commit", commit_id));
        }
        self.commit(account, connection_id, commit_id)?
            .ok_or_else(|| StateError::not_found("commit", commit_id))
    }

    pub(crate) fn commit(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        commit_id: CommitId,
    ) -> SResult<Option<CommitRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, commit_id, parent_id, catalog_root, operation_ids_json, status
             FROM commits WHERE connection_id = ?1 AND commit_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                commit_id.as_bytes().as_slice()
            ],
            s::read_commit,
        )
    }

    /// Walks retained committed ancestry from `from` (or the newest committed
    /// commit) toward the root, resumable through `after`.
    pub(crate) fn list_ancestry(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        from: Option<CommitId>,
        after: Option<CommitId>,
        limit: u32,
    ) -> SResult<Vec<CommitRecord>> {
        let mut out = Vec::new();
        let mut cursor = match from {
            Some(id) => Some(id),
            None => self.newest_committed(account, connection_id)?,
        };
        let mut skipping = after.is_some();
        while let Some(commit_id) = cursor {
            let Some(record) = self.commit(account, connection_id, commit_id)? else {
                break;
            };
            let parent = record.parent_id;
            if skipping {
                if Some(commit_id) == after {
                    skipping = false;
                }
            } else {
                out.push(record);
                if out.len() >= limit as usize {
                    break;
                }
            }
            cursor = parent;
        }
        Ok(out)
    }

    fn newest_committed(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Option<CommitId>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT commit_id FROM commits WHERE connection_id = ?1 AND status = 'committed'
             ORDER BY created_at_ms DESC LIMIT 1",
            params![connection_id.as_bytes().as_slice()],
            |row| c::commit_id(row.get_ref(0)?),
        )
    }

    // ---------------------------------------------------------------
    // Event cursors and scan safety (account database)
    // ---------------------------------------------------------------

    /// Persists a remote invalidation and its opaque cursor in one transaction.
    /// The invalidation is durable before the cursor advances past it.
    pub(crate) fn record_head_invalidation(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        cursor: Option<&str>,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE event_cursors SET pending_head_refresh = 1, head_refresh_generation = head_refresh_generation + 1,
                    cursor = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice(), cursor, now],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownConnection(connection_id));
        }
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn ack_head_refresh(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        generation: u64,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "UPDATE event_cursors SET pending_head_refresh = 0, updated_at_ms = ?2
             WHERE connection_id = ?1 AND head_refresh_generation = ?3",
            params![
                connection_id.as_bytes().as_slice(),
                now,
                schema::checked_i64(generation)?
            ],
        )?;
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn begin_scan(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        volume_id: &str,
        journal_id: &str,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "UPDATE event_cursors SET scan_epoch = scan_epoch + 1, scan_complete = 0, scan_invalidated = 0,
                    volume_id = ?2, journal_id = ?3, usn_cursor = NULL, updated_at_ms = ?4
             WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice(), volume_id, journal_id, now],
        )?;
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn complete_scan(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        usn_cursor: Option<u64>,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE event_cursors SET scan_complete = 1, usn_cursor = ?2, updated_at_ms = ?3 WHERE connection_id = ?1",
            params![
                connection_id.as_bytes().as_slice(),
                usn_cursor.map(schema::checked_i64).transpose()?,
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownConnection(connection_id));
        }
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    /// Overflow, journal reset/wrap, denied access, or an unavailable volume
    /// invalidate the scan's deletion evidence.
    pub(crate) fn invalidate_scan(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE event_cursors SET scan_invalidated = 1, scan_complete = 0, updated_at_ms = ?2 WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice(), now],
        )?;
        if changed == 0 {
            return Err(StateError::UnknownConnection(connection_id));
        }
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    pub(crate) fn scan_state(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Option<ScanState>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, cursor, pending_head_refresh, volume_id, journal_id, usn_cursor,
                    scan_epoch, scan_complete, scan_invalidated, head_refresh_generation
             FROM event_cursors WHERE connection_id = ?1",
            params![connection_id.as_bytes().as_slice()],
            s::read_scan,
        )
    }

    /// Ensures the durable event/scan cursor row exists for a connection,
    /// seeding the identity the caller observed when the row is created. An
    /// existing row is never rewritten: an opaque cursor, a pending refresh
    /// and scan evidence recorded earlier survive repeated registration,
    /// finalization and reconciliation; observed identity changes land through
    /// `begin_scan`, which supersedes stale deletion evidence.
    pub(crate) fn init_event_cursor(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        volume_id: &str,
        journal_id: &str,
    ) -> SResult<ScanState> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        insert_event_cursor_row(conn, connection_id, volume_id, journal_id, now)?;
        self.scan_state(account, connection_id)?
            .ok_or(StateError::UnknownConnection(connection_id))
    }

    // ---------------------------------------------------------------
    // Conflicts (account database)
    // ---------------------------------------------------------------

    pub(crate) fn record_conflict(
        &mut self,
        account: AccountKey,
        conflict: &ConflictRecord,
    ) -> SResult<ConflictRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO conflicts
               (connection_id, conflict_id, item_id, competing_ops_json, revisions_json, original_names_json,
                resolution_state, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(connection_id, conflict_id) DO NOTHING",
            params![
                conflict.connection_id.as_bytes().as_slice(),
                conflict.conflict_id.as_bytes().as_slice(),
                conflict.item_id.as_bytes().as_slice(),
                c::to_json("competing_ops_json", &conflict.competing_ops)?,
                c::to_json("revisions_json", &conflict.revisions_json)?,
                c::to_json("original_names_json", &conflict.original_names)?,
                s::resolution_text(conflict.resolution_state),
                now,
            ],
        )?;
        self.conflict(account, conflict.connection_id, conflict.conflict_id)?
            .ok_or_else(|| StateError::not_found("conflict", conflict.conflict_id))
    }

    pub(crate) fn resolve_conflict(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        conflict_id: ConflictId,
        resolution: ConflictResolution,
    ) -> SResult<ConflictRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE conflicts SET resolution_state = ?3, updated_at_ms = ?4 WHERE connection_id = ?1 AND conflict_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                conflict_id.as_bytes().as_slice(),
                s::resolution_text(resolution),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("conflict", conflict_id));
        }
        self.conflict(account, connection_id, conflict_id)?
            .ok_or_else(|| StateError::not_found("conflict", conflict_id))
    }

    pub(crate) fn conflict(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        conflict_id: ConflictId,
    ) -> SResult<Option<ConflictRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, conflict_id, item_id, competing_ops_json, revisions_json, original_names_json,
                    resolution_state, created_at_ms
             FROM conflicts WHERE connection_id = ?1 AND conflict_id = ?2",
            params![connection_id.as_bytes().as_slice(), conflict_id.as_bytes().as_slice()],
            s::read_conflict,
        )
    }

    pub(crate) fn list_conflicts(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<ConflictRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT connection_id, conflict_id, item_id, competing_ops_json, revisions_json, original_names_json,
                    resolution_state, created_at_ms
             FROM conflicts WHERE connection_id = ?1 ORDER BY created_at_ms, conflict_id",
            params![connection_id.as_bytes().as_slice()],
            s::read_conflict,
        )
    }

    // ---------------------------------------------------------------
    // Local actions (account database)
    // ---------------------------------------------------------------

    pub(crate) fn record_local_action(
        &mut self,
        account: AccountKey,
        action: &LocalAction,
    ) -> SResult<LocalAction> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO local_actions
               (connection_id, action_id, item_id, kind, expected_file_id, expected_generation, expected_usn,
                old_version, new_version, source_path, target_path, recovery_path, state, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
            params![
                action.connection_id.as_bytes().as_slice(),
                action.action_id.as_bytes().as_slice(),
                action.item_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                s::action_kind_text(action.kind),
                action.expected_file_id,
                action.expected_generation.map(schema::checked_i64).transpose()?,
                action.expected_usn.map(schema::checked_i64).transpose()?,
                action.old_version.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                action.new_version.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                action.source_path.as_ref().map(|p| c::path_text(p)).transpose()?,
                action.target_path.as_ref().map(|p| c::path_text(p)).transpose()?,
                action.recovery_path.as_ref().map(|p| c::path_text(p)).transpose()?,
                s::action_state_text(action.state),
                now,
            ],
        )?;
        self.local_action(account, action.connection_id, action.action_id)?
            .ok_or_else(|| StateError::not_found("local_action", action.action_id))
    }

    pub(crate) fn set_local_action_state(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        action_id: ActionId,
        state: LocalActionState,
    ) -> SResult<LocalAction> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        // The state change and its error clearing are one durable step: a
        // page projection can never observe a new state with a stale failure.
        let tx = conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE local_actions SET state = ?3, updated_at_ms = ?4 WHERE connection_id = ?1 AND action_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                action_id.as_bytes().as_slice(),
                s::action_state_text(state),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("local_action", action_id));
        }
        clear_work_error_conn(
            &tx,
            connection_id,
            WorkErrorKind::Action,
            *action_id.as_uuid(),
        )?;
        tx.commit()?;
        self.local_action(account, connection_id, action_id)?
            .ok_or_else(|| StateError::not_found("local_action", action_id))
    }

    pub(crate) fn complete_local_action(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        action_id: ActionId,
        completion: LocalActionState,
        observed_usn: Option<u64>,
    ) -> SResult<LocalAction> {
        if !matches!(
            completion,
            LocalActionState::Applied | LocalActionState::Recovered
        ) {
            return Err(StateError::invalid_state(
                "local_action",
                action_id,
                "completion must be applied or recovered",
            ));
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let tx = conn.unchecked_transaction()?;
        let mut action = query_optional(
            &tx,
            &format!("SELECT {LOCAL_ACTION_COLUMNS} FROM local_actions WHERE connection_id = ?1 AND action_id = ?2"),
            params![connection_id.as_bytes().as_slice(), action_id.as_bytes().as_slice()],
            s::read_local_action,
        )?.ok_or_else(|| StateError::not_found("local_action", action_id))?;
        if matches!(
            action.state,
            LocalActionState::Applied | LocalActionState::Recovered
        ) {
            return Ok(action);
        }
        if action.expected_generation == Some(0)
            && action.kind != LocalActionKind::DeletePlaceholder
        {
            let item_id = action.item_id.ok_or_else(|| {
                StateError::invalid_state(
                    "local_action",
                    action_id,
                    "materialized action has no item",
                )
            })?;
            record_materialized_conn(&tx, connection_id, item_id, observed_usn)?;
        }
        tx.execute(
            "UPDATE local_actions SET state = ?3, updated_at_ms = ?4 WHERE connection_id = ?1 AND action_id = ?2",
            params![
                connection_id.as_bytes().as_slice(), action_id.as_bytes().as_slice(),
                s::action_state_text(completion), now,
            ],
        )?;
        clear_work_error_conn(
            &tx,
            connection_id,
            WorkErrorKind::Action,
            *action_id.as_uuid(),
        )?;
        tx.commit()?;
        action.state = completion;
        Ok(action)
    }

    pub(crate) fn local_action(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        action_id: ActionId,
    ) -> SResult<Option<LocalAction>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            &format!(
                "SELECT {LOCAL_ACTION_COLUMNS} FROM local_actions WHERE connection_id = ?1 AND action_id = ?2"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                action_id.as_bytes().as_slice()
            ],
            s::read_local_action,
        )
    }

    /// Every journaled local action of one connection, optionally one state,
    /// in the durable replay order described by [`action_replay_order`].
    pub(crate) fn list_local_actions(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        state: Option<LocalActionState>,
    ) -> SResult<Vec<LocalAction>> {
        let conn = self.account_conn(account)?;
        let mut rows = match state {
            None => query_many(
                conn,
                &format!(
                    "SELECT {LOCAL_ACTION_COLUMNS}, created_at_ms FROM local_actions WHERE connection_id = ?1 ORDER BY created_at_ms"
                ),
                params![connection_id.as_bytes().as_slice()],
                read_action_work_row,
            )?,
            Some(state) => query_many(
                conn,
                &format!(
                    "SELECT {LOCAL_ACTION_COLUMNS}, created_at_ms FROM local_actions WHERE connection_id = ?1 AND state = ?2 ORDER BY created_at_ms"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    s::action_state_text(state)
                ],
                read_action_work_row,
            )?,
        };
        action_replay_order(&mut rows);
        Ok(rows.into_iter().map(|(_, action)| action).collect())
    }

    /// Unfinished journaled local actions of one connection in the durable
    /// replay order described by [`action_replay_order`].
    pub(crate) fn pending_local_actions(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<LocalAction>> {
        let conn = self.account_conn(account)?;
        let mut rows = query_many(
            conn,
            &format!("SELECT {LOCAL_ACTION_COLUMNS}, created_at_ms FROM local_actions WHERE connection_id = ?1
             AND state IN ('pending', 'in_progress') ORDER BY created_at_ms"),
            params![connection_id.as_bytes().as_slice()],
            read_action_work_row,
        )?;
        action_replay_order(&mut rows);
        Ok(rows.into_iter().map(|(_, action)| action).collect())
    }

    // ---------------------------------------------------------------
    // Local observations (account database)
    // ---------------------------------------------------------------

    /// Records a local observation: a new durable generation with `dirty` set.
    pub(crate) fn bump_observation(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        observed_usn: Option<u64>,
    ) -> SResult<LocalObservation> {
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO local_observations
               (connection_id, item_id, generation, observed_usn, dirty, pin_requested, pin_complete, excluded, scan_epoch)
             VALUES (?1, ?2, 1, ?3, 1, 0, 0, 0, 0)
             ON CONFLICT(connection_id, item_id) DO UPDATE SET
               generation = local_observations.generation + 1,
               observed_usn = excluded.observed_usn,
               dirty = 1",
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice(),
                observed_usn.map(schema::checked_i64).transpose()?
            ],
        )?;
        self.observation(account, connection_id, item_id)?
            .ok_or_else(|| StateError::not_found("observation", item_id))
    }

    pub(crate) fn record_materialized(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        observed_usn: Option<u64>,
    ) -> SResult<bool> {
        record_materialized_conn(
            self.account_conn(account)?,
            connection_id,
            item_id,
            observed_usn,
        )
    }

    pub(crate) fn set_observation_flags(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        flags: ObservationFlags,
    ) -> SResult<LocalObservation> {
        if flags.dirty.is_none()
            && flags.pin_requested.is_none()
            && flags.pin_complete.is_none()
            && flags.excluded.is_none()
        {
            return self
                .observation(account, connection_id, item_id)?
                .ok_or_else(|| StateError::not_found("observation", item_id));
        }
        // NULL keeps the existing column value; every parameter slot is always
        // bound so the statement has a fixed shape.
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE local_observations SET
                dirty = COALESCE(?3, dirty),
                pin_requested = COALESCE(?4, pin_requested),
                pin_complete = COALESCE(?5, pin_complete),
                excluded = COALESCE(?6, excluded)
             WHERE connection_id = ?1 AND item_id = ?2",
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice(),
                flags.dirty.map(i64::from),
                flags.pin_requested.map(i64::from),
                flags.pin_complete.map(i64::from),
                flags.excluded.map(i64::from),
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("observation", item_id));
        }
        self.observation(account, connection_id, item_id)?
            .ok_or_else(|| StateError::not_found("observation", item_id))
    }

    /// Review and transition the whole subtree at one durable boundary. The
    /// recursive query follows connection-scoped parent identities, including
    /// tombstones that may still have local work. UNION also terminates cycles
    /// without silently truncating a deep subtree. Inclusion invalidates old
    /// presence evidence, not item history: exclusion is never a remote edit.
    pub(crate) fn set_subtree_excluded(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        excluded: bool,
    ) -> SResult<bool> {
        let conn = self.account_conn(account)?;
        let tx = conn.unchecked_transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM items WHERE connection_id = ?1 AND item_id = ?2)",
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice()
            ],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StateError::not_found("item", item_id));
        }
        let changed = tx.execute(
            "WITH RECURSIVE subtree(item_id) AS (
                 SELECT item_id FROM items WHERE connection_id = ?1 AND item_id = ?2
                 UNION
                 SELECT child.item_id FROM items AS child
                 JOIN subtree AS parent ON child.parent_id = parent.item_id
                 WHERE child.connection_id = ?1
             )
             INSERT INTO local_observations
               (connection_id, item_id, generation, observed_usn, dirty, pin_requested,
                pin_complete, excluded, scan_epoch)
             SELECT ?1, item_id, 0, NULL, 0, 0, 0, ?3, 0 FROM subtree
             WHERE ?3 = 0 OR NOT EXISTS (
                 SELECT 1 FROM subtree AS member
                 JOIN local_observations AS observation
                   ON observation.connection_id = ?1 AND observation.item_id = member.item_id
                 WHERE observation.dirty = 1 OR observation.pin_requested = 1
             )
             ON CONFLICT(connection_id, item_id) DO UPDATE SET
               generation = CASE WHEN local_observations.excluded = 1 AND excluded.excluded = 0
                                 THEN 0 ELSE local_observations.generation END,
               observed_usn = CASE WHEN local_observations.excluded = 1 AND excluded.excluded = 0
                                   THEN NULL ELSE local_observations.observed_usn END,
               excluded = excluded.excluded",
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice(),
                i64::from(excluded),
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    pub(crate) fn observation(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> SResult<Option<LocalObservation>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT connection_id, item_id, generation, observed_usn, dirty, pin_requested, pin_complete, excluded, scan_epoch
             FROM local_observations WHERE connection_id = ?1 AND item_id = ?2",
            params![connection_id.as_bytes().as_slice(), item_id.as_bytes().as_slice()],
            s::read_observation,
        )
    }

    // ---------------------------------------------------------------
    // Common bases (account database)
    // ---------------------------------------------------------------

    /// Stores (or replaces) the remembered base item record for
    /// (connection, item, commit). `item_json` is canonical format bytes and
    /// is stored exactly as given: it is validated to be JSON but never
    /// re-serialized, so byte identity survives restart. A row already holding
    /// the same bytes is not rewritten.
    pub(crate) fn put_common_base(
        &mut self,
        account: AccountKey,
        record: &CommonBaseRecord,
    ) -> SResult<CommonBaseRecord> {
        let conn = self.account_conn(account)?;
        write_common_base(conn, record)?;
        select_common_base(conn, record.connection_id, record.item_id, record.commit_id)?
            .ok_or_else(|| StateError::not_found("common_base", record.item_id))
    }

    /// One worker command and one SQLite transaction for a whole sealed
    /// common-base namespace: every record lands or none does. A caller's
    /// commit therefore costs one durable transaction, never one per item, and
    /// no other command can interleave with the batch. A record whose stored
    /// `item_json` already matches byte-for-byte is not rewritten; the returned
    /// flags report per record whether a row was actually written. Rows absent
    /// from the batch are never removed — per-commit history is durable work,
    /// not a cache — so nothing already remembered can go missing.
    pub(crate) fn put_common_bases(
        &mut self,
        account: AccountKey,
        records: &[CommonBaseRecord],
    ) -> SResult<Vec<bool>> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.account_conn(account)?;
        let tx = conn.unchecked_transaction()?;
        let mut written = Vec::with_capacity(records.len());
        for record in records {
            written.push(write_common_base(&tx, record)?);
        }
        tx.commit()?;
        Ok(written)
    }

    pub(crate) fn get_common_base(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
        commit_id: CommitId,
    ) -> SResult<Option<CommonBaseRecord>> {
        select_common_base(
            self.account_conn(account)?,
            connection_id,
            item_id,
            commit_id,
        )
    }

    pub(crate) fn list_common_bases(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        commit_id: CommitId,
    ) -> SResult<Vec<CommonBaseRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT connection_id, item_id, commit_id, item_json FROM common_bases
             WHERE connection_id = ?1 AND commit_id = ?2 ORDER BY item_id",
            params![
                connection_id.as_bytes().as_slice(),
                commit_id.as_bytes().as_slice()
            ],
            s::read_common_base,
        )
    }

    // ---------------------------------------------------------------
    // Items (account database)
    // ---------------------------------------------------------------

    pub(crate) fn upsert_item(
        &mut self,
        account: AccountKey,
        item: &ItemRecord,
    ) -> SResult<ItemRecord> {
        let conn = self.account_conn(account)?;
        write_item(conn, item)?;
        select_item(conn, item.connection_id, item.item_id)?
            .ok_or_else(|| StateError::not_found("item", item.item_id))
    }

    /// One worker command and one SQLite transaction for a whole registry
    /// write: every record lands or none does, and no other command can
    /// interleave with the batch. A record whose stored row already matches
    /// the requested record column-for-column is not rewritten; the returned
    /// flags report per record whether a row was actually written (`false`
    /// for an identical row). Rows absent from the batch are never removed:
    /// the registry must keep every item durable work refers to.
    pub(crate) fn upsert_items(
        &mut self,
        account: AccountKey,
        items: &[ItemRecord],
    ) -> SResult<Vec<bool>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.account_conn(account)?;
        let tx = conn.unchecked_transaction()?;
        let mut written = Vec::with_capacity(items.len());
        for item in items {
            written.push(write_item(&tx, item)?);
        }
        tx.commit()?;
        Ok(written)
    }

    pub(crate) fn item(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> SResult<Option<ItemRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            &format!("SELECT {ITEM_COLUMNS} FROM items WHERE connection_id = ?1 AND item_id = ?2"),
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice()
            ],
            s::read_item,
        )
    }

    /// Returns root-to-item ancestry with one recursive query and a hard
    /// depth bound. No filesystem or network work occurs in the state worker.
    pub(crate) fn item_ancestry(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        item_id: ItemId,
    ) -> SResult<Vec<ItemRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "WITH RECURSIVE ancestry(depth, {ITEM_COLUMNS}) AS (
                     SELECT 0, {ITEM_COLUMNS} FROM items
                     WHERE connection_id = ?1 AND item_id = ?2
                     UNION ALL
                     SELECT ancestry.depth + 1, parent.connection_id, parent.item_id,
                            parent.parent_id, parent.name, parent.name_key, parent.kind,
                            parent.revision, parent.content_version_id, parent.deleted,
                            parent.metadata_json
                     FROM items AS parent
                     JOIN ancestry
                       ON parent.connection_id = ancestry.connection_id
                      AND parent.item_id = ancestry.parent_id
                     WHERE ancestry.depth < 512
                 )
                 SELECT {ITEM_COLUMNS} FROM ancestry ORDER BY depth DESC"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                item_id.as_bytes().as_slice()
            ],
            s::read_item,
        )
    }

    /// Resolves the item currently bound to a content version, backed by the
    /// `items_by_version` index. Used for download transfer naming when no
    /// operation identifies an item. A live item is preferred; ties are broken
    /// deterministically by item id, so the answer is stable across queries.
    pub(crate) fn item_for_version(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        version_id: VersionId,
    ) -> SResult<Option<ItemRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            &format!(
                "SELECT {ITEM_COLUMNS} FROM items
                 WHERE connection_id = ?1 AND content_version_id = ?2
                 ORDER BY deleted, item_id LIMIT 1"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                version_id.as_bytes().as_slice(),
            ],
            s::read_item,
        )
    }

    pub(crate) fn list_children(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        parent_id: Option<ItemId>,
        include_deleted: bool,
    ) -> SResult<Vec<ItemRecord>> {
        let deleted_clause = if include_deleted {
            ""
        } else {
            " AND deleted = 0"
        };
        let conn = self.account_conn(account)?;
        match parent_id {
            Some(parent) => query_many(
                conn,
                &format!(
                    "SELECT {ITEM_COLUMNS} FROM items WHERE connection_id = ?1 AND parent_id = ?2{deleted_clause} ORDER BY name_key"
                ),
                params![
                    connection_id.as_bytes().as_slice(),
                    parent.as_bytes().as_slice()
                ],
                s::read_item,
            ),
            None => query_many(
                conn,
                &format!(
                    "SELECT {ITEM_COLUMNS} FROM items WHERE connection_id = ?1 AND parent_id IS NULL{deleted_clause} ORDER BY name_key"
                ),
                params![connection_id.as_bytes().as_slice()],
                s::read_item,
            ),
        }
    }

    pub(crate) fn excluded_observations(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<LocalObservation>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT connection_id, item_id, generation, observed_usn, dirty, pin_requested, pin_complete, excluded, scan_epoch
             FROM local_observations WHERE connection_id = ?1 AND excluded = 1 ORDER BY item_id",
            params![connection_id.as_bytes().as_slice()],
            s::read_observation,
        )
    }

    pub(crate) fn unmaterialized_items(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<Vec<ItemRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT i.connection_id, i.item_id, i.parent_id, i.name, i.name_key, i.kind,
                    i.revision, i.content_version_id, i.deleted, i.metadata_json
             FROM items AS i JOIN local_observations AS o
               ON o.connection_id = i.connection_id AND o.item_id = i.item_id
             WHERE i.connection_id = ?1 AND i.deleted = 0 AND o.generation = 0 AND o.excluded = 0
             ORDER BY i.item_id",
            params![connection_id.as_bytes().as_slice()],
            s::read_item,
        )
    }

    pub(crate) fn list_all_items(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        include_deleted: bool,
    ) -> SResult<Vec<ItemRecord>> {
        let deleted_clause = if include_deleted {
            ""
        } else {
            " AND deleted = 0"
        };
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {ITEM_COLUMNS} FROM items WHERE connection_id = ?1{deleted_clause} ORDER BY parent_id, name_key, item_id"
            ),
            params![connection_id.as_bytes().as_slice()],
            s::read_item,
        )
    }

    // ---------------------------------------------------------------
    // Path agreement mirror (account database)
    // ---------------------------------------------------------------

    /// Inserts the local mirror of one shared path-agreement record. This is
    /// CAS on absence: a row already present is never overwritten here (the
    /// stored revision is reported as the actual, revision 0 means absent),
    /// and an update must go through [`Self::update_path_agreement`]. The
    /// mirror may be created at any record revision, so a fresh device adopts
    /// the shared record it observed as-is.
    pub(crate) fn insert_path_agreement(
        &mut self,
        account: AccountKey,
        row: &PathAgreementRow,
    ) -> SResult<PathAgreementWorkRow> {
        let conn = self.account_conn(account)?;
        let record = validate_agreement_row(conn, row)?;
        if let Some(stored) = select_path_agreement(conn, row.connection_id, &row.path_hash)? {
            return Err(StateError::RevisionMismatch {
                expected: 0,
                actual: stored.row.revision,
            });
        }
        let now = schema::checked_i64(schema::now_ms())?;
        conn.execute(
            "INSERT INTO path_agreements
               (connection_id, path_hash, path, record_json, revision, remote_etag, staging_json,
                pending_operation_id, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
            params![
                row.connection_id.as_bytes().as_slice(),
                row.path_hash.as_bytes().as_slice(),
                row.path.as_str(),
                row.record_json,
                schema::checked_i64(row.revision)?,
                row.remote_etag,
                row.staging_json.as_ref().map(|json| json.to_string()),
                record
                    .pending
                    .as_ref()
                    .map(|pending| pending.operation_id.as_bytes().as_slice()),
                now,
            ],
        )?;
        select_path_agreement(conn, row.connection_id, &row.path_hash)?
            .ok_or_else(|| StateError::not_found("path agreement", &row.path))
    }

    /// CAS-updates one mirror row to a new record state. `expected_revision`
    /// is the locally stored revision the update is based on; a stale or
    /// absent row is rejected with the stored revision (0 means absent). A
    /// CAS update never repoints a record: the exact path and the full stable
    /// binding must match the stored record, and the shared record revision
    /// only moves forward (its content only changes by advancing it). Remote
    /// validator and staging evidence may move without a record change, and a
    /// byte-identical replay rewrites nothing.
    pub(crate) fn update_path_agreement(
        &mut self,
        account: AccountKey,
        row: &PathAgreementRow,
        expected_revision: u64,
    ) -> SResult<PathAgreementWorkRow> {
        self.update_path_agreement_inner(account, row, expected_revision, false)
    }

    /// Projects only `pending.manual_action` into the local mirror at its
    /// current shared revision. Every other record field, including the
    /// pending transition's identity and evidence, must remain identical.
    pub(crate) fn project_path_agreement_manual_action(
        &mut self,
        account: AccountKey,
        row: &PathAgreementRow,
        expected_revision: u64,
    ) -> SResult<PathAgreementWorkRow> {
        self.update_path_agreement_inner(account, row, expected_revision, true)
    }

    fn update_path_agreement_inner(
        &mut self,
        account: AccountKey,
        row: &PathAgreementRow,
        expected_revision: u64,
        manual_action_projection: bool,
    ) -> SResult<PathAgreementWorkRow> {
        let conn = self.account_conn(account)?;
        let record = validate_agreement_row(conn, row)?;
        let stored = select_path_agreement(conn, row.connection_id, &row.path_hash)?.ok_or(
            StateError::RevisionMismatch {
                expected: expected_revision,
                actual: 0,
            },
        )?;
        if stored.row.revision != expected_revision {
            return Err(StateError::RevisionMismatch {
                expected: expected_revision,
                actual: stored.row.revision,
            });
        }
        if stored.row.path != row.path {
            return Err(StateError::invalid_state(
                "path agreement",
                &row.path,
                "the stored record agrees about a different path",
            ));
        }
        let stored_record = hfdrive_core::path_agreement::from_bytes(
            stored.row.record_json.as_bytes(),
        )
        .map_err(|err| {
            StateError::invalid_state(
                "path agreement",
                &row.path,
                format!("stored record is unreadable: {err}"),
            )
        })?;
        if stored_record.binding != record.binding {
            return Err(StateError::invalid_state(
                "path agreement",
                &row.path,
                "record binding does not match the stored record's binding",
            ));
        }
        if manual_action_projection {
            if record.revision != stored.row.revision {
                return Err(StateError::invalid_state(
                    "path agreement",
                    &row.path,
                    "local manual-action projection must preserve the shared revision",
                ));
            }
            if row.record_json != stored.row.record_json {
                let mut shared_record = stored_record.clone();
                match (&mut shared_record.pending, &record.pending) {
                    (Some(shared), Some(projected)) => {
                        shared.manual_action = projected.manual_action.clone();
                    }
                    _ => {
                        return Err(StateError::invalid_state(
                            "path agreement",
                            &row.path,
                            "local projection requires the same pending transition",
                        ));
                    }
                }
                if shared_record != record {
                    return Err(StateError::invalid_state(
                        "path agreement",
                        &row.path,
                        "local projection may change only pending.manual_action",
                    ));
                }
            }
        } else if record.revision < stored.row.revision
            || (record.revision == stored.row.revision && row.record_json != stored.row.record_json)
        {
            return Err(StateError::invalid_state(
                "path agreement",
                &row.path,
                "record revision does not advance past the stored revision",
            ));
        }
        if row == &stored.row
            || (manual_action_projection && row.record_json == stored.row.record_json)
        {
            return Ok(stored);
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let changed = if manual_action_projection {
            conn.execute(
                "UPDATE path_agreements
                 SET record_json = ?4, updated_at_ms = ?5
                 WHERE connection_id = ?1 AND path_hash = ?2 AND revision = ?3",
                params![
                    row.connection_id.as_bytes().as_slice(),
                    row.path_hash.as_bytes().as_slice(),
                    schema::checked_i64(expected_revision)?,
                    row.record_json,
                    now,
                ],
            )?
        } else {
            conn.execute(
                "UPDATE path_agreements
                 SET record_json = ?4, revision = ?5, remote_etag = ?6, staging_json = ?7,
                     pending_operation_id = ?8, updated_at_ms = ?9
                 WHERE connection_id = ?1 AND path_hash = ?2 AND revision = ?3",
                params![
                    row.connection_id.as_bytes().as_slice(),
                    row.path_hash.as_bytes().as_slice(),
                    schema::checked_i64(expected_revision)?,
                    row.record_json,
                    schema::checked_i64(row.revision)?,
                    row.remote_etag,
                    row.staging_json.as_ref().map(|json| json.to_string()),
                    record
                        .pending
                        .as_ref()
                        .map(|pending| pending.operation_id.as_bytes().as_slice()),
                    now,
                ],
            )?
        };
        if changed != 1 {
            let actual: Option<i64> = query_optional(
                conn,
                "SELECT revision FROM path_agreements WHERE connection_id = ?1 AND path_hash = ?2",
                params![
                    row.connection_id.as_bytes().as_slice(),
                    row.path_hash.as_bytes().as_slice()
                ],
                |source| source.get(0).map_err(Into::into),
            )?;
            let actual = u64::try_from(actual.unwrap_or(0)).map_err(|_| {
                StateError::invalid_state(
                    "path agreement",
                    &row.path,
                    "stored revision is negative",
                )
            })?;
            return Err(StateError::RevisionMismatch {
                expected: expected_revision,
                actual,
            });
        }
        select_path_agreement(conn, row.connection_id, &row.path_hash)?
            .ok_or_else(|| StateError::not_found("path agreement", &row.path))
    }

    /// The mirror row of one exact path, if this device has one. Absence is
    /// never a deletion: an agreed Hub deletion is a row whose record carries
    /// the agreed-deleted state, and a never-uploaded path has no row.
    pub(crate) fn path_agreement(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        path: &OrdinaryPath,
    ) -> SResult<Option<PathAgreementWorkRow>> {
        let conn = self.account_conn(account)?;
        select_path_agreement(
            conn,
            connection_id,
            &hfdrive_core::path_agreement::path_hash(path),
        )
    }

    /// One connection's mirror rows in the stable `path_hash` keyset order.
    /// `after` is a pure ordered position (the last hash of the previous
    /// page), `limit` is 1..=200, and a short page ends the listing.
    pub(crate) fn list_path_agreements(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        after: Option<Sha256Digest>,
        limit: u32,
    ) -> SResult<Vec<PathAgreementWorkRow>> {
        let bound = checked_list_limit(limit)?;
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {PATH_AGREEMENT_COLUMNS}, created_at_ms, updated_at_ms FROM path_agreements
                 WHERE connection_id = ?1 AND (?2 IS NULL OR path_hash > ?2)
                 ORDER BY path_hash LIMIT ?3"
            ),
            params![
                connection_id.as_bytes().as_slice(),
                after.map(|digest| digest.as_bytes().to_vec()),
                bound
            ],
            read_path_agreement_work,
        )
    }

    /// The mirror rows whose record carries an unfinished pending transition
    /// (its durable operation identity), in durable oldest-first
    /// `(created_at_ms, path_hash)` order: the pending-only scheduling view.
    /// Settled rows are excluded in SQL and never rescanned.
    pub(crate) fn list_pending_path_agreements(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        limit: u32,
    ) -> SResult<Vec<PathAgreementWorkRow>> {
        let bound = checked_list_limit(limit)?;
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &format!(
                "SELECT {PATH_AGREEMENT_COLUMNS}, created_at_ms, updated_at_ms FROM path_agreements
                 WHERE connection_id = ?1 AND pending_operation_id IS NOT NULL
                 ORDER BY created_at_ms, path_hash LIMIT ?2"
            ),
            params![connection_id.as_bytes().as_slice(), bound],
            read_path_agreement_work,
        )
    }

    /// The bounded user-action view. SQLite excludes settled and automatic
    /// transitions before applying the durable order and display bound; the
    /// `path_agreements_pending_manual` partial index makes that exclusion an
    /// index search, so an automatic backlog of any size costs nothing.
    pub(crate) fn list_pending_manual_path_agreements(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        limit: u32,
    ) -> SResult<Vec<PathAgreementWorkRow>> {
        let bound = checked_list_limit(limit)?;
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            &pending_manual_path_agreements_sql(),
            params![connection_id.as_bytes().as_slice(), bound],
            read_path_agreement_work,
        )
    }

    // ---------------------------------------------------------------
    // Probe created-key journal (account database)
    // ---------------------------------------------------------------

    /// Reserves one exact key the probe run may create. Reservations are
    /// written before any external create effect.
    pub(crate) fn reserve_probe_key(
        &mut self,
        account: AccountKey,
        record: &ProbeKeyRecord,
    ) -> SResult<ProbeKeyRecord> {
        if record.state != ProbeKeyState::Reserved {
            return Err(StateError::invalid_state(
                "probe_key",
                &record.key,
                "keys start Reserved",
            ));
        }
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        conn.execute(
            "INSERT INTO probe_keys (run_id, connection_id, setup_id, key, state, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'reserved', ?5, ?5)
             ON CONFLICT(run_id, connection_id, key) DO NOTHING",
            params![
                record.run_id.as_bytes().as_slice(),
                record.connection_id.as_bytes().as_slice(),
                record.setup_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
                record.key,
                now
            ],
        )?;
        self.probe_key(account, record.connection_id, record.run_id, &record.key)?
            .ok_or_else(|| StateError::not_found("probe_key", &record.key))
    }

    pub(crate) fn set_probe_key_state(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        run_id: GenerationId,
        key: &str,
        state: ProbeKeyState,
    ) -> SResult<ProbeKeyRecord> {
        let now = schema::checked_i64(schema::now_ms())?;
        let conn = self.account_conn(account)?;
        let changed = conn.execute(
            "UPDATE probe_keys SET state = ?4, updated_at_ms = ?5 WHERE run_id = ?1 AND connection_id = ?2 AND key = ?3",
            params![
                run_id.as_bytes().as_slice(),
                connection_id.as_bytes().as_slice(),
                key,
                s::probe_key_state_text(state),
                now
            ],
        )?;
        if changed == 0 {
            return Err(StateError::not_found("probe_key", key));
        }
        self.probe_key(account, connection_id, run_id, key)?
            .ok_or_else(|| StateError::not_found("probe_key", key))
    }

    pub(crate) fn probe_key(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        run_id: GenerationId,
        key: &str,
    ) -> SResult<Option<ProbeKeyRecord>> {
        let conn = self.account_conn(account)?;
        query_optional(
            conn,
            "SELECT run_id, connection_id, setup_id, key, state FROM probe_keys
             WHERE run_id = ?1 AND connection_id = ?2 AND key = ?3",
            params![
                run_id.as_bytes().as_slice(),
                connection_id.as_bytes().as_slice(),
                key
            ],
            s::read_probe_key,
        )
    }

    /// Lists every key reserved by exactly this run — the only keys cleanup may
    /// consider. Ordered deterministically.
    pub(crate) fn probe_keys(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        run_id: GenerationId,
    ) -> SResult<Vec<ProbeKeyRecord>> {
        let conn = self.account_conn(account)?;
        query_many(
            conn,
            "SELECT run_id, connection_id, setup_id, key, state FROM probe_keys
             WHERE run_id = ?1 AND connection_id = ?2 ORDER BY key",
            params![
                run_id.as_bytes().as_slice(),
                connection_id.as_bytes().as_slice()
            ],
            s::read_probe_key,
        )
    }

    /// The exact confirmed-created keys of a run: the only deletable set.
    pub(crate) fn probe_cleanup_candidates(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        run_id: GenerationId,
    ) -> SResult<Vec<ProbeKeyRecord>> {
        Ok(self
            .probe_keys(account, connection_id, run_id)?
            .into_iter()
            .filter(|record| record.state == ProbeKeyState::Created)
            .collect())
    }

    // ---------------------------------------------------------------
    // Settings (control for global scope, account for account scope)
    // ---------------------------------------------------------------

    /// Evaluates account-activation admission in this worker job, before the
    /// settings read/compare/write sequence. Rejection performs no durable work.
    pub(crate) fn set_settings_if<F>(
        &mut self,
        account: AccountKey,
        scope_id: &str,
        value: &serde_json::Value,
        expected_revision: Option<u64>,
        admitted: F,
    ) -> SResult<Option<SettingsRow>>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(None);
        }
        self.set_settings(Some(account), scope_id, value, expected_revision)
            .map(Some)
    }

    /// A guarded, CAS'd settings write whose revision comparison happens in
    /// the SQL write itself (one `BEGIN IMMEDIATE` transaction): a competing
    /// store over the same database can never slip a newer revision between
    /// the comparison and the update, and `Committed` carries the write's own
    /// revision. `expected_revision: None` writes unconditionally.
    pub(crate) fn write_settings_cas<F>(
        &mut self,
        account: AccountKey,
        scope_id: &str,
        value: &serde_json::Value,
        expected_revision: Option<u64>,
        admitted: F,
    ) -> SResult<crate::model::SettingsWrite>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(crate::model::SettingsWrite::NotAdmitted);
        }
        let conn = self.account_conn(account)?;
        let now = schema::checked_i64(schema::now_ms())?;
        let value_text = c::to_json("value_json", value)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let outcome = (|| -> SResult<crate::model::SettingsWrite> {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT revision FROM settings WHERE scope_id = ?1",
                    params![scope_id],
                    |row| row.get(0),
                )
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let new_revision = existing.unwrap_or(0) as u64 + 1;
            let changed = match existing {
                None => {
                    if expected_revision.is_some() {
                        0
                    } else {
                        conn.execute(
                            "INSERT INTO settings (scope_id, revision, value_json, updated_at_ms) VALUES (?1, ?2, ?3, ?4)",
                            params![scope_id, schema::checked_i64(new_revision)?, value_text, now],
                        )?
                    }
                }
                Some(current) => {
                    if expected_revision.is_some_and(|expected| current as u64 != expected) {
                        0
                    } else {
                        // The revision is compared **in the write**, so a
                        // competing store's newer revision is never
                        // overwritten by this older clear or restore.
                        conn.execute(
                            "UPDATE settings SET revision = ?2, value_json = ?3, updated_at_ms = ?4 WHERE scope_id = ?1 AND revision = ?5",
                            params![
                                scope_id,
                                schema::checked_i64(new_revision)?,
                                value_text,
                                now,
                                current
                            ],
                        )?
                    }
                }
            };
            if changed == 0 {
                return Ok(crate::model::SettingsWrite::RevisionMismatch);
            }
            Ok(crate::model::SettingsWrite::Committed(SettingsRow {
                scope_id: scope_id.to_owned(),
                revision: new_revision,
                value_json: value.clone(),
            }))
        })();
        match outcome {
            Ok(outcome) => {
                conn.execute_batch("COMMIT")?;
                Ok(outcome)
            }
            Err(error) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    /// One-SQL membership/disposition snapshot: the durable connection row
    /// and the explicit-disconnect marker in a single statement, so a
    /// competing store can never interleave a removal between two reads. The
    /// marker counts as disconnected for every value except `false` — a
    /// pending compensation object included — so a half-settled marker is
    /// never treated as a reconnected drive.
    pub(crate) fn member_disposition_snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<crate::model::MemberDispositionSnapshot> {
        let conn = self.account_conn(account)?;
        conn.query_row(
            "SELECT
                EXISTS(SELECT 1 FROM connections WHERE connection_id = ?1),
                EXISTS(SELECT 1 FROM settings
                        WHERE scope_id = ?2 AND value_json != 'false')",
            params![
                connection_id.as_bytes().as_slice(),
                format!("connection/{connection_id}/disconnected")
            ],
            |row| {
                Ok(crate::model::MemberDispositionSnapshot {
                    member: row.get(0)?,
                    disconnected: row.get(1)?,
                })
            },
        )
        .map_err(Into::into)
    }

    /// Commits the resume pause intent (`paused = false`) only while the
    /// connection row still exists and its explicit-disconnect marker is not
    /// set — all checked and written inside **one SQLite transaction** on the
    /// account connection, so neither another worker job nor a second state
    /// store over the same database can interleave a removal or a marker
    /// between the reads and the upsert.
    pub(crate) fn commit_resume_intent_if_member<F>(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
        admitted: F,
    ) -> SResult<crate::model::PauseCommit>
    where
        F: FnOnce() -> bool,
    {
        if !admitted() {
            return Ok(crate::model::PauseCommit::NotAdmitted);
        }
        let conn = self.account_conn(account)?;
        // `BEGIN IMMEDIATE`: the whole check-and-write runs under a write
        // lock, so a competing second store over the same database fails
        // cleanly at its own BEGIN instead of aborting this transaction
        // mid-upsert with SQLITE_BUSY_SNAPSHOT.
        conn.execute_batch("BEGIN IMMEDIATE")?;
        let outcome = (|| -> SResult<crate::model::PauseCommit> {
            {
                let mut member =
                    conn.prepare("SELECT 1 FROM connections WHERE connection_id = ?1")?;
                if !member.exists(params![connection_id.as_bytes().as_slice()])? {
                    return Ok(crate::model::PauseCommit::MemberRemoved);
                }
            }
            {
                // A pending compensation object counts as disconnected too:
                // a half-settled marker is never treated as a reconnected
                // drive.
                let mut marked = conn.prepare(
                    "SELECT 1 FROM settings WHERE scope_id = ?1 AND value_json != 'false'",
                )?;
                if marked.exists(params![format!("connection/{connection_id}/disconnected")])? {
                    return Ok(crate::model::PauseCommit::MemberDisconnected);
                }
            }
            let scope = format!("connection/{connection_id}/paused");
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT revision FROM settings WHERE scope_id = ?1",
                    params![scope],
                    |row| row.get(0),
                )
                .map(Some)
                .or_else(|error| match error {
                    rusqlite::Error::QueryReturnedNoRows => Ok(None),
                    other => Err(other),
                })?;
            let now = schema::checked_i64(schema::now_ms())?;
            let new_revision = existing.unwrap_or(0) as u64 + 1;
            let value_text = c::to_json("value_json", &serde_json::Value::Bool(false))?;
            match existing {
                None => {
                    conn.execute(
                        "INSERT INTO settings (scope_id, revision, value_json, updated_at_ms) VALUES (?1, ?2, ?3, ?4)",
                        params![scope, schema::checked_i64(new_revision)?, value_text, now],
                    )?;
                }
                Some(existing) => {
                    conn.execute(
                        "UPDATE settings SET revision = ?2, value_json = ?3, updated_at_ms = ?4 WHERE scope_id = ?1 AND revision = ?5",
                        params![
                            scope,
                            schema::checked_i64(new_revision)?,
                            value_text,
                            now,
                            existing
                        ],
                    )?;
                }
            }
            Ok(crate::model::PauseCommit::Written(SettingsRow {
                scope_id: scope,
                revision: new_revision,
                value_json: serde_json::Value::Bool(false),
            }))
        })();
        match outcome {
            Ok(outcome) => {
                conn.execute_batch("COMMIT")?;
                Ok(outcome)
            }
            Err(error) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    pub(crate) fn set_settings(
        &mut self,
        account: Option<AccountKey>,
        scope_id: &str,
        value: &serde_json::Value,
        expected_revision: Option<u64>,
    ) -> SResult<SettingsRow> {
        let now = schema::checked_i64(schema::now_ms())?;
        let value_text = c::to_json("value_json", value)?;
        let existing = self.settings(account, scope_id)?;
        let revision = match (&existing, expected_revision) {
            (None, None) => 0u64,
            (None, Some(expected)) => {
                return Err(StateError::RevisionMismatch {
                    expected,
                    actual: 0,
                });
            }
            (Some(row), None) => row.revision,
            (Some(row), Some(expected)) => {
                if row.revision != expected {
                    return Err(StateError::RevisionMismatch {
                        expected,
                        actual: row.revision,
                    });
                }
                row.revision
            }
        };
        let new_revision = revision + 1;
        let insert = existing.is_none();
        let conn = match account {
            None => &self.control,
            Some(key) => self.account_conn(key)?,
        };
        if insert {
            conn.execute(
                "INSERT INTO settings (scope_id, revision, value_json, updated_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![scope_id, schema::checked_i64(new_revision)?, value_text, now],
            )?;
        } else {
            conn.execute(
                "UPDATE settings SET revision = ?2, value_json = ?3, updated_at_ms = ?4 WHERE scope_id = ?1",
                params![scope_id, schema::checked_i64(new_revision)?, value_text, now],
            )?;
        }
        self.settings(account, scope_id)?
            .ok_or_else(|| StateError::not_found("settings", scope_id))
    }

    pub(crate) fn settings(
        &mut self,
        account: Option<AccountKey>,
        scope_id: &str,
    ) -> SResult<Option<SettingsRow>> {
        let conn = match account {
            None => &self.control,
            Some(key) => self.account_conn(key)?,
        };
        query_optional(
            conn,
            "SELECT scope_id, revision, value_json FROM settings WHERE scope_id = ?1",
            params![scope_id],
            s::read_settings,
        )
    }

    // ---------------------------------------------------------------
    // Retention accounting (read-only; no deletion method exists)
    // ---------------------------------------------------------------

    pub(crate) fn retention_snapshot(
        &mut self,
        account: AccountKey,
        connection_id: ConnectionId,
    ) -> SResult<RetentionSnapshot> {
        let conn = self.account_conn(account)?;
        let retained_commits: i64 = conn.query_row(
            "SELECT COUNT(*) FROM commits WHERE connection_id = ?1 AND status IN ('committed', 'applied')",
            params![connection_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        let pending_upload_reservations: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbox WHERE connection_id = ?1
             AND snapshot_id IS NOT NULL AND state NOT IN ('published', 'local_apply_pending', 'complete')",
            params![connection_id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        Ok(RetentionSnapshot {
            epoch: 0,
            retained_commits: u64::try_from(retained_commits).unwrap_or(0),
            pending_upload_reservations: u64::try_from(pending_upload_reservations).unwrap_or(0),
        })
    }
}

// ------------------------------------------------------------------
// Supporting types and helpers
// ------------------------------------------------------------------

/// Internal shape mirroring a setup journal row for cross-database writes.
struct SetupMirror {
    setup_id: SetupId,
    connection_id: ConnectionId,
    operation_id: OperationId,
    account_key: AccountKey,
    binding_json: String,
    initialize: bool,
    bucket_creation_operation_id: Option<OperationId>,
    request_fingerprint: Sha256Digest,
    phase: SetupPhase,
    status: SetupStatus,
    created_resources_json: String,
    preview_json: Option<String>,
    root_path: Option<String>,
    mode: Option<ConnectionMode>,
    credential_ref: Option<String>,
    probe_evidence_json: Option<String>,
    failure_reason: Option<String>,
    evidence_generation: u64,
    account_committed: bool,
}

fn pending_repair_scope(setup_id: SetupId) -> String {
    format!("setup/{setup_id}/pending-repair/v1")
}

fn setup_config(record: &SetupRecord) -> serde_json::Value {
    let mut config = serde_json::json!({
        "setup_id": record.setup_id.to_string(),
        "initialize": record.initialize,
        "evidence_generation": record.evidence_generation,
    });
    for key in [
        "root_item_id",
        "visibility",
        "visibility_revision",
        "accepted_visibility_revision",
        "public_consent_required",
    ] {
        if let Some(value) = record
            .preview_json
            .as_ref()
            .and_then(|preview| preview.get(key))
            .cloned()
        {
            config[key] = value;
        }
    }
    config
}

/// Fingerprint binding one operation id to one exact setup request. Built from
/// the persisted column values so any difference in the request is visible.
fn setup_fingerprint(draft: &SetupDraft) -> SResult<Sha256Digest> {
    let mut hasher = Sha256::new();
    hasher.update(draft.operation_id.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(draft.account_key.as_bytes());
    hasher.update([0]);
    hasher.update(draft.binding.workspace_id.as_bytes());
    hasher.update([0]);
    let bucket = &draft.binding.bucket;
    for part in [
        s::owner_kind_text(bucket.owner_kind),
        bucket.owner_id.as_str(),
        bucket.owner_namespace.as_str(),
        bucket.bucket_id.as_str(),
        bucket.bucket_name.as_str(),
        draft.binding.prefix.as_str(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    hasher.update([u8::from(draft.initialize)]);
    Ok(Sha256Digest::from_bytes(hasher.finalize().into()))
}

/// Digest binding one operation id to one canonical request body.
pub(crate) fn request_digest(kind: &str, request: &serde_json::Value) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(request.to_string().as_bytes());
    Sha256Digest::from_bytes(hasher.finalize().into())
}

/// Durable outbox transitions with their evidence.
#[derive(Debug, Clone)]
pub enum OutboxTransition {
    SnapshotReady {
        snapshot_id: SnapshotId,
    },
    Recaptured {
        snapshot_id: SnapshotId,
    },
    PayloadReady {
        object_ref: hfdrive_core::storage::ObjectRef,
    },
    MetadataReady {
        candidate_commit: CommitId,
        candidate_head_json: serde_json::Value,
        expected_etag: String,
    },
    PublishUnknown {
        retry_class: RetryClass,
        next_attempt_at_ms: Option<u64>,
    },
    Published,
    Rebased {
        snapshot_id: SnapshotId,
    },
    LocalApplyPending,
}

impl OutboxTransition {
    pub fn target(&self) -> OutboxState {
        match self {
            Self::SnapshotReady { .. } => OutboxState::SnapshotReady,
            Self::Recaptured { .. } => OutboxState::Observed,
            Self::PayloadReady { .. } => OutboxState::PayloadReady,
            Self::MetadataReady { .. } => OutboxState::MetadataReady,
            Self::PublishUnknown { .. } => OutboxState::PublishUnknown,
            Self::Published => OutboxState::Published,
            Self::Rebased { .. } => OutboxState::Observed,
            Self::LocalApplyPending => OutboxState::LocalApplyPending,
        }
    }
}

/// Result of completing an operation's local side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionOutcome {
    Completed {
        generation: u64,
    },
    CompletedWithNewerGeneration {
        operation_generation: u64,
        current_generation: u64,
    },
}

/// How the caller resolved an interrupted external operation.
#[derive(Debug, Clone)]
pub enum OperationResolution {
    EffectFound {
        result: serde_json::Value,
    },
    EffectAbsentSafeToRetry,
    /// Durable operation-specific evidence proves that partial effects can be
    /// resumed without duplication or overwriting an unrelated remote object.
    ResumeVerified,
    GiveUp {
        reason: String,
    },
}

/// Selective flags for a local observation; `None` leaves the column alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct ObservationFlags {
    pub dirty: Option<bool>,
    pub pin_requested: Option<bool>,
    pub pin_complete: Option<bool>,
    pub excluded: Option<bool>,
}

/// The row bound of a bounded listing. Listings are limited to 200 rows, so no
/// caller can make the state layer materialize an unbounded page, and no
/// offset prefix grows across calls.
fn checked_list_limit(limit: u32) -> SResult<i64> {
    if !(1..=200).contains(&limit) {
        return Err(StateError::invalid_state(
            "work page",
            limit,
            "page limit must be 1..=200",
        ));
    }
    Ok(i64::from(limit))
}

/// The `limit + 1` overflow-probe bound for keyset-paged listings (see
/// [`checked_list_limit`]): the extra row lets the caller detect overflow and
/// fail closed instead of omitting work.
fn checked_page_limit(limit: u32) -> SResult<i64> {
    Ok(checked_list_limit(limit)? + 1)
}

/// Inserts the durable event/scan bookkeeping row for a connection. An
/// existing row is never rewritten: an opaque cursor, a pending refresh or
/// scan evidence recorded earlier survives every later registration,
/// finalization and reconciliation.
fn insert_event_cursor_row(
    conn: &Connection,
    connection_id: ConnectionId,
    volume_id: &str,
    journal_id: &str,
    now: i64,
) -> SResult<()> {
    conn.execute(
        "INSERT INTO event_cursors
           (connection_id, cursor, pending_head_refresh, volume_id, journal_id, usn_cursor, scan_epoch,
            scan_complete, scan_invalidated, updated_at_ms)
         VALUES (?1, NULL, 0, ?2, ?3, NULL, 0, 0, 0, ?4)
         ON CONFLICT(connection_id) DO NOTHING",
        params![connection_id.as_bytes().as_slice(), volume_id, journal_id, now],
    )?;
    Ok(())
}

/// Registers a connection's event/scan bookkeeping at a durable boundary,
/// seeding the identity the state already records for it: the registry's
/// volume GUID, or the provider's durable registration record. With neither,
/// the row is explicitly unknown — it holds no cursor, no pending refresh and
/// no scan evidence, so it is deletion-ineligible until `begin_scan` records
/// the observed volume and journal.
fn ensure_event_cursor_row(
    conn: &Connection,
    connection_id: ConnectionId,
    now: i64,
) -> SResult<()> {
    let existing: Option<()> = query_optional(
        conn,
        "SELECT 1 FROM event_cursors WHERE connection_id = ?1",
        params![connection_id.as_bytes().as_slice()],
        |_| Ok(()),
    )?;
    if existing.is_some() {
        return Ok(());
    }
    let volume_id = initial_event_volume(conn, connection_id)?;
    insert_event_cursor_row(conn, connection_id, &volume_id, UNOBSERVED_JOURNAL_ID, now)
}

/// The best volume identity known for a connection before any scan observes
/// one. Real recorded identity wins; the journal is never recorded before a
/// scan, so it stays explicitly unknown.
fn initial_event_volume(conn: &Connection, connection_id: ConnectionId) -> SResult<String> {
    let registry_volume: Option<String> = query_optional(
        conn,
        "SELECT volume_guid FROM connections WHERE connection_id = ?1",
        params![connection_id.as_bytes().as_slice()],
        |row| c::text_opt(row.get_ref(0)?, "volume_guid"),
    )?
    .flatten()
    .filter(|volume| !volume.is_empty());
    if let Some(volume_id) = registry_volume {
        return Ok(volume_id);
    }
    // The provider's registration record is the other place a real volume
    // identity is durably recorded before a scan runs. A missing or malformed
    // record simply leaves the identity unknown.
    let scope = format!("connection/{connection_id}/registration");
    let registration: Option<serde_json::Value> = query_optional(
        conn,
        "SELECT value_json FROM settings WHERE scope_id = ?1",
        params![scope],
        |row| c::text_opt(row.get_ref(0)?, "value_json"),
    )?
    .flatten()
    .and_then(|text| serde_json::from_str(&text).ok());
    Ok(registration
        .as_ref()
        .and_then(|value| value.get("volume_guid"))
        .and_then(serde_json::Value::as_str)
        .filter(|volume| !volume.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| UNOBSERVED_VOLUME_ID.to_owned()))
}

/// Deletes one recorded work failure. Durable state advances call this inside
/// their own transaction so the new state and the cleared failure are one
/// durable step.
fn clear_work_error_conn(
    conn: &Connection,
    connection_id: ConnectionId,
    kind: WorkErrorKind,
    work_id: uuid::Uuid,
) -> SResult<()> {
    conn.execute(
        "DELETE FROM work_errors WHERE connection_id = ?1 AND work_kind = ?2 AND work_id = ?3",
        params![
            connection_id.as_bytes().as_slice(),
            s::work_error_kind_text(kind),
            work_id.as_bytes().as_slice(),
        ],
    )?;
    Ok(())
}

/// Clear one attempt's stale errors as a unit: the owning operation's outbox
/// failure and the transfer-journal failures of its transfer rows. A freshly
/// admitted retry supersedes all of them even when no transition or progress
/// write follows (a bind-only retry writes neither).
fn clear_attempt_errors_conn(
    conn: &Connection,
    connection_id: ConnectionId,
    operation_id: OperationId,
) -> SResult<()> {
    clear_work_error_conn(
        conn,
        connection_id,
        WorkErrorKind::Outbox,
        *operation_id.as_uuid(),
    )?;
    let owned_transfers = query_many(
        conn,
        "SELECT transfer_id FROM transfers WHERE connection_id = ?1 AND operation_id = ?2",
        params![
            connection_id.as_bytes().as_slice(),
            operation_id.as_bytes().as_slice()
        ],
        |row| c::transfer_id(row.get_ref(0)?),
    )?;
    for transfer_id in owned_transfers {
        clear_work_error_conn(
            conn,
            connection_id,
            WorkErrorKind::Transfer,
            *transfer_id.as_uuid(),
        )?;
    }
    Ok(())
}

/// Shared generation guard for observation-only evidence and atomic action
/// completion. The caller's transaction owns this update when an action closes.
fn record_materialized_conn(
    conn: &Connection,
    connection_id: ConnectionId,
    item_id: ItemId,
    observed_usn: Option<u64>,
) -> SResult<bool> {
    Ok(conn.execute(
        "UPDATE local_observations SET generation = 1, observed_usn = ?3, dirty = 0
         WHERE connection_id = ?1 AND item_id = ?2 AND generation = 0 AND excluded = 0",
        params![
            connection_id.as_bytes().as_slice(),
            item_id.as_bytes().as_slice(),
            observed_usn.map(schema::checked_i64).transpose()?,
        ],
    )? != 0)
}

/// Stores one remembered base item record, reporting whether a row was
/// written. `item_json` is canonical format bytes: validated as JSON and
/// stored exactly as given. A stored row that already holds those exact bytes
/// is not rewritten — a replayed write is a no-op on durable media.
fn write_common_base(conn: &Connection, record: &CommonBaseRecord) -> SResult<bool> {
    if serde_json::from_str::<serde_json::Value>(&record.item_json).is_err() {
        return Err(StateError::invalid_state(
            "common_base",
            record.item_id,
            "item_json is not valid JSON",
        ));
    }
    if common_base_stored_verbatim(conn, record)? {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO common_bases (connection_id, item_id, commit_id, item_json)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(connection_id, item_id, commit_id) DO UPDATE SET item_json = excluded.item_json",
        params![
            record.connection_id.as_bytes().as_slice(),
            record.item_id.as_bytes().as_slice(),
            record.commit_id.as_bytes().as_slice(),
            record.item_json,
        ],
    )?;
    Ok(true)
}

/// True when the stored row already holds exactly the bytes this record would
/// write, so the rewrite would be a byte-identical no-op on durable media.
/// TEXT/BLOB equality is byte equality; anything that differs is rewritten.
fn common_base_stored_verbatim(conn: &Connection, record: &CommonBaseRecord) -> SResult<bool> {
    let found: Option<i64> = query_optional(
        conn,
        "SELECT 1 FROM common_bases
          WHERE connection_id = ?1 AND item_id = ?2 AND commit_id = ?3 AND item_json = ?4",
        params![
            record.connection_id.as_bytes().as_slice(),
            record.item_id.as_bytes().as_slice(),
            record.commit_id.as_bytes().as_slice(),
            record.item_json,
        ],
        |row| Ok(row.get(0)?),
    )?;
    Ok(found.is_some())
}

fn select_common_base(
    conn: &Connection,
    connection_id: ConnectionId,
    item_id: ItemId,
    commit_id: CommitId,
) -> SResult<Option<CommonBaseRecord>> {
    query_optional(
        conn,
        "SELECT connection_id, item_id, commit_id, item_json FROM common_bases
         WHERE connection_id = ?1 AND item_id = ?2 AND commit_id = ?3",
        params![
            connection_id.as_bytes().as_slice(),
            item_id.as_bytes().as_slice(),
            commit_id.as_bytes().as_slice()
        ],
        s::read_common_base,
    )
}

/// Writes one durable item registry record, reporting whether a row was
/// written. A stored row that already equals the requested record
/// column-for-column is not rewritten: unchanged rows cost no durable write
/// when a commit refreshes a large registry.
fn write_item(conn: &Connection, item: &ItemRecord) -> SResult<bool> {
    let metadata_json = c::to_json("metadata_json", &item.metadata_json)?;
    if item_stored_identically(conn, item, &metadata_json)? {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO items
           (connection_id, item_id, parent_id, name, name_key, kind, revision, content_version_id, deleted, metadata_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(connection_id, item_id) DO UPDATE SET
           parent_id = excluded.parent_id, name = excluded.name, name_key = excluded.name_key,
           kind = excluded.kind, revision = excluded.revision, content_version_id = excluded.content_version_id,
           deleted = excluded.deleted, metadata_json = excluded.metadata_json",
        params![
            item.connection_id.as_bytes().as_slice(),
            item.item_id.as_bytes().as_slice(),
            item.parent_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
            item.name,
            item.name_key,
            s::item_kind_text(item.kind),
            item.revision.as_bytes().as_slice(),
            item.content_version_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
            i64::from(item.deleted),
            metadata_json,
        ],
    )?;
    Ok(true)
}

/// True when the stored row already holds exactly the column values this
/// record would write, so the rewrite would be a byte-identical no-op on
/// durable media. TEXT/BLOB equality is byte equality and `IS` covers the
/// nullable columns; anything that differs is rewritten.
fn item_stored_identically(
    conn: &Connection,
    item: &ItemRecord,
    metadata_json: &str,
) -> SResult<bool> {
    let found: Option<i64> = query_optional(
        conn,
        "SELECT 1 FROM items
          WHERE connection_id = ?1 AND item_id = ?2
            AND parent_id IS ?3 AND name = ?4 AND name_key = ?5 AND kind = ?6
            AND revision = ?7 AND content_version_id IS ?8 AND deleted = ?9 AND metadata_json = ?10",
        params![
            item.connection_id.as_bytes().as_slice(),
            item.item_id.as_bytes().as_slice(),
            item.parent_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
            item.name,
            item.name_key,
            s::item_kind_text(item.kind),
            item.revision.as_bytes().as_slice(),
            item.content_version_id.map(|id| *id.as_bytes()).map(|b| b.to_vec()),
            i64::from(item.deleted),
            metadata_json,
        ],
        |row| Ok(row.get(0)?),
    )?;
    Ok(found.is_some())
}

fn select_item(
    conn: &Connection,
    connection_id: ConnectionId,
    item_id: ItemId,
) -> SResult<Option<ItemRecord>> {
    query_optional(
        conn,
        &format!("SELECT {ITEM_COLUMNS} FROM items WHERE connection_id = ?1 AND item_id = ?2"),
        params![
            connection_id.as_bytes().as_slice(),
            item_id.as_bytes().as_slice()
        ],
        s::read_item,
    )
}

/// Validates one mirror row before any write: `record_json` must decode as a
/// canonical agreement record repeating the row's exact path and revision,
/// the row's path hash must be the SHA-256 of that exact path (the entry-key
/// identity), the record must carry the connection's stable owner/bucket/
/// workspace identities, and the evidence columns must stay within bounds.
fn validate_agreement_row(
    conn: &Connection,
    row: &PathAgreementRow,
) -> SResult<hfdrive_core::path_agreement::PathAgreement> {
    let invalid = |detail: String| StateError::invalid_state("path agreement", &row.path, detail);
    let record = hfdrive_core::path_agreement::from_bytes(row.record_json.as_bytes())
        .map_err(|err| invalid(format!("record is not a valid agreement record: {err}")))?;
    if record.path != row.path {
        return Err(invalid(
            "record path does not match the mirror path".to_owned(),
        ));
    }
    if record.revision != row.revision {
        return Err(invalid(
            "record revision does not match the mirror revision".to_owned(),
        ));
    }
    if hfdrive_core::path_agreement::path_hash(&row.path) != row.path_hash {
        return Err(invalid(
            "mirror path hash does not match the exact path".to_owned(),
        ));
    }
    let identities = query_optional(
        conn,
        "SELECT owner_id, bucket_id, workspace_id FROM connections WHERE connection_id = ?1",
        params![row.connection_id.as_bytes().as_slice()],
        |source| {
            Ok((
                c::text(source.get_ref(0)?, "owner_id")?,
                c::text(source.get_ref(1)?, "bucket_id")?,
                c::workspace_id(source.get_ref(2)?)?,
            ))
        },
    )?
    .ok_or(StateError::UnknownConnection(row.connection_id))?;
    if record.binding.owner_id.as_str() != identities.0
        || record.binding.bucket_id.as_str() != identities.1
        || record.binding.workspace_id != identities.2
    {
        return Err(invalid(
            "record binding does not match the connection's stable identities".to_owned(),
        ));
    }
    if let Some(etag) = &row.remote_etag
        && (etag.is_empty() || etag.len() > MAX_REMOTE_ETAG_BYTES)
    {
        return Err(invalid(
            "remote validator is empty or exceeds its bound".to_owned(),
        ));
    }
    if let Some(staging) = &row.staging_json
        && staging.to_string().len() > MAX_STAGING_EVIDENCE_BYTES
    {
        return Err(invalid("staging evidence exceeds its bound".to_owned()));
    }
    Ok(record)
}

fn select_path_agreement(
    conn: &Connection,
    connection_id: ConnectionId,
    path_hash: &Sha256Digest,
) -> SResult<Option<PathAgreementWorkRow>> {
    query_optional(
        conn,
        &format!(
            "SELECT {PATH_AGREEMENT_COLUMNS}, created_at_ms, updated_at_ms FROM path_agreements
             WHERE connection_id = ?1 AND path_hash = ?2"
        ),
        params![
            connection_id.as_bytes().as_slice(),
            path_hash.as_bytes().as_slice()
        ],
        read_path_agreement_work,
    )
}

fn read_path_agreement_work(row: &rusqlite::Row<'_>) -> SResult<PathAgreementWorkRow> {
    Ok(PathAgreementWorkRow {
        row: s::read_path_agreement(row)?,
        created_at_ms: c::unsigned(row.get_ref(7)?, "path_agreements.created_at_ms")?,
        updated_at_ms: c::unsigned(row.get_ref(8)?, "path_agreements.updated_at_ms")?,
    })
}

/// The bounded user-action statement, shared with its plan regression so the
/// planned statement is the executed statement. Its filter is exactly the
/// `path_agreements_pending_manual` partial index's predicate, so SQLite
/// answers the page from that index in `(created_at_ms, path_hash)` order and
/// stops at the display bound: settled rows and any automatic backlog are
/// never walked.
fn pending_manual_path_agreements_sql() -> String {
    format!(
        "SELECT {PATH_AGREEMENT_COLUMNS}, created_at_ms, updated_at_ms FROM path_agreements
         WHERE connection_id = ?1 AND pending_operation_id IS NOT NULL
           AND json_extract(record_json, '$.pending.manual_action') IS NOT NULL
         ORDER BY created_at_ms, path_hash LIMIT ?2"
    )
}

fn read_action_work_row(row: &rusqlite::Row<'_>) -> SResult<(u64, LocalAction)> {
    Ok((
        c::unsigned(row.get_ref(13)?, "local_actions.created_at_ms")?,
        s::read_local_action(row)?,
    ))
}

/// The explicit durable replay order of journaled local actions, shared by
/// every read that drives execution: the oldest durable creation first, and
/// within one creation instant core's apply blocks (`Other` is the
/// `PreserveDirty` recovery step that must precede the destructive work it
/// preserves for, then creates, renames, updates, deletes) with
/// `CreatePlaceholder` rows ordered parents before children by the depth of
/// their journaled target path. The journaled target paths are the only
/// ordering evidence: the mutable item registry is never consulted, so an
/// orphaned or cycle-truncated chain — or an insertion interrupted between
/// rows — cannot demote a parent to child-first id order, and an unfiltered
/// history read issues no per-row queries at all. A parent create is also
/// promoted ahead of a descendant that journaled earlier (an older
/// `created_at_ms` is insertion evidence, never dependency order) — see
/// [`promote_ancestor_creates`]. Creates without a journaled target path
/// cannot prove their depth and sort after the proven ones; equal keys fall
/// back to item id and then action id. [`Db::list_action_rows`] deliberately
/// keeps its `(created_at_ms, action_id)` work-page cursor order — it is the
/// paged activity projection, never the execution read.
fn action_replay_order(rows: &mut Vec<(u64, LocalAction)>) {
    rows.sort_by_key(|(created_at_ms, action)| {
        let depth = match (action.kind, action.target_path.as_deref()) {
            (LocalActionKind::CreatePlaceholder, Some(path)) => (1u8, path_depth(path)),
            (LocalActionKind::CreatePlaceholder, None) => (2u8, 0usize),
            _ => (0u8, 0usize),
        };
        (
            *created_at_ms,
            action_replay_block(action.kind),
            depth,
            action.item_id,
            action.action_id,
        )
    });
    promote_ancestor_creates(rows);
}

/// The number of components of a journaled target path. A parent create's
/// path is a strict component prefix of its descendant's, so it is always
/// strictly shallower however the shared ancestors were journaled.
fn path_depth(path: &Path) -> usize {
    path.components().count()
}

/// Promotes each create ahead of its descendants even when a descendant
/// journaled earlier (finding a smaller `created_at_ms`), while every row
/// unrelated to the dependency keeps its exact slot: only the slots that
/// dependency-constrained creates occupy are refilled, parents first and
/// otherwise in the base order. The dependency edges come from journaled
/// target paths — one nearest-ancestor edge per create, a forest — never
/// from the mutable registry, whose ancestry may be missing, orphaned or
/// cycle-truncated exactly when the journal already knows better.
fn promote_ancestor_creates(rows: &mut Vec<(u64, LocalAction)>) {
    let mut entries: Vec<JournalPath> = rows
        .iter()
        .enumerate()
        .filter(|(_, (_, action))| action.kind == LocalActionKind::CreatePlaceholder)
        .filter_map(|(row, (_, action))| {
            action
                .target_path
                .as_deref()
                .and_then(|path| JournalPath::new(row, path))
        })
        .collect();
    if entries.len() < 2 {
        return;
    }
    // A path's descendants follow it contiguously in this order, so a stack
    // sweep finds each create's nearest journaled ancestor in one pass.
    entries.sort_by(|left, right| left.parts.cmp(&right.parts).then(left.row.cmp(&right.row)));
    let mut parents: BTreeMap<usize, usize> = BTreeMap::new();
    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut stack: Vec<usize> = Vec::new();
    for index in 0..entries.len() {
        while let Some(&top) = stack.last() {
            if is_strict_ancestor(&entries[top].parts, &entries[index].parts) {
                break;
            }
            stack.pop();
        }
        if let Some(&top) = stack.last() {
            let (parent, child) = (entries[top].row, entries[index].row);
            parents.insert(child, parent);
            children.entry(parent).or_default().push(child);
        }
        stack.push(index);
    }
    if parents.is_empty() {
        return;
    }
    let constrained: BTreeSet<usize> = parents
        .iter()
        .flat_map(|(&child, &parent)| [child, parent])
        .collect();
    // The forest admits every parent-first order; the stable one keeps the
    // base order wherever the dependencies leave a choice. Each create has at
    // most one journaled ancestor, so a child becomes ready exactly once.
    let mut ready: BTreeSet<usize> = constrained
        .iter()
        .copied()
        .filter(|row| !parents.contains_key(row))
        .collect();
    let mut ordered = Vec::with_capacity(constrained.len());
    while let Some(row) = ready.pop_first() {
        ordered.push(row);
        if let Some(descendants) = children.get(&row) {
            ready.extend(descendants.iter().copied());
        }
    }
    debug_assert_eq!(
        ordered.len(),
        constrained.len(),
        "the journaled ancestry is acyclic"
    );
    let mut order: Vec<usize> = (0..rows.len()).collect();
    for (slot, row) in constrained.iter().copied().zip(ordered) {
        order[slot] = row;
    }
    let mut taken: Vec<Option<(u64, LocalAction)>> =
        std::mem::take(rows).into_iter().map(Some).collect();
    for index in order {
        rows.push(
            taken[index]
                .take()
                .expect("each journaled row is placed once"),
        );
    }
}

/// One journaled create's target path as an ancestry key: the components
/// folded with the same collision key the registry uses for name equality
/// (`name_key`), so a parent/child pair journaled under case- or
/// normalization-variant spellings still relates.
struct JournalPath {
    row: usize,
    parts: Vec<Vec<u8>>,
}

impl JournalPath {
    fn new(row: usize, path: &Path) -> Option<Self> {
        let parts: Vec<Vec<u8>> = path
            .components()
            .map(|component| {
                hfdrive_core::names::collision_key(&component.as_os_str().to_string_lossy())
            })
            .collect();
        if parts.is_empty() {
            return None;
        }
        Some(Self { row, parts })
    }
}

/// Whether `ancestor` names a strict component prefix of `path`.
fn is_strict_ancestor(ancestor: &[Vec<u8>], path: &[Vec<u8>]) -> bool {
    ancestor.len() < path.len() && path.starts_with(ancestor)
}

/// Core's apply-block order as the durable kind ranks it. `Other` is the
/// provider's `PreserveDirty` recovery step and must stay ahead of the
/// destructive action it preserves for; the block order otherwise reproduces
/// the planner's `(kind, item_id)` sort.
fn action_replay_block(kind: LocalActionKind) -> u8 {
    match kind {
        LocalActionKind::Other => 0,
        LocalActionKind::CreatePlaceholder => 1,
        LocalActionKind::Rename => 2,
        LocalActionKind::UpdatePlaceholder => 3,
        LocalActionKind::DeletePlaceholder => 4,
        LocalActionKind::Hydrate
        | LocalActionKind::Dehydrate
        | LocalActionKind::SetPin
        | LocalActionKind::ConvertToNormal => 5,
    }
}

pub(crate) fn query_optional<T, F>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    map: F,
) -> SResult<Option<T>>
where
    F: FnOnce(&rusqlite::Row<'_>) -> SResult<T>,
{
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    match rows.next()? {
        None => Ok(None),
        Some(row) => Ok(Some(map(row)?)),
    }
}

pub(crate) fn query_many<T, F>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    map: F,
) -> SResult<Vec<T>>
where
    F: Fn(&rusqlite::Row<'_>) -> SResult<T>,
{
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        out.push(map(row)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::ids::WorkspaceId;
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, DriveBinding, Namespace, OwnerId, OwnerKind,
        RemotePrefix,
    };

    fn previewed() -> (tempfile::TempDir, Db, AccountKey, SetupRecord) {
        let tmp = tempfile::tempdir().unwrap();
        let mut db = Db::open(crate::StatePaths::new(tmp.path().to_path_buf())).unwrap();
        let account = AccountKey::from_subject("https://huggingface.co", "replay-order");
        db.record_account(&AccountRecord {
            account_key: account,
            issuer: "https://huggingface.co".to_owned(),
            subject: "replay-order".to_owned(),
            namespace: "test-user".to_owned(),
            credential_ref: CredentialRef("oauth.cred".to_owned()),
            auth_epoch: 0,
            status: AccountStatus::Active,
        })
        .unwrap();
        let setup = db
            .reserve_setup(&SetupDraft {
                operation_id: OperationId::new(),
                account_key: account,
                binding: DriveBinding {
                    account_key: account,
                    workspace_id: WorkspaceId::new(),
                    bucket: BucketBinding {
                        bucket_id: BucketId::new("test-bucket".to_owned()).unwrap(),
                        bucket_name: BucketName::new("test-bucket".to_owned()).unwrap(),
                        owner_id: OwnerId::new("test-owner".to_owned()).unwrap(),
                        owner_kind: OwnerKind::Personal,
                        owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
                    },
                    prefix: RemotePrefix::workspace(),
                },
                initialize: true,
            })
            .unwrap();
        let setup = db
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({}),
                tmp.path().to_path_buf(),
                ConnectionMode::Writable,
            )
            .unwrap();
        (tmp, db, account, setup)
    }

    /// A second state store over the same database can remove the connection
    /// or set its disconnect marker between any two reads of another store:
    /// the resume commit is one SQLite transaction, so it never writes
    /// `paused = false` over a member that left or one the user disconnected,
    /// and no orphan `paused` row survives a removal.
    #[test]
    fn resume_commit_is_atomic_against_a_second_store_over_the_same_database() {
        let (tmp, mut db, account, connection) = connected();
        // A second store over the same database.
        let mut other = Db::open(crate::StatePaths::new(tmp.path().to_path_buf())).unwrap();

        // The member is live and unmarked: the commit writes — this is the
        // Resume commit point.
        let committed = db
            .commit_resume_intent_if_member(account, connection, || true)
            .unwrap();
        assert!(matches!(committed, crate::model::PauseCommit::Written(_)));

        // The second store sets the disconnect marker: the commit refuses
        // with the Disconnect disposition and writes nothing.
        other
            .set_settings(
                Some(account),
                &format!("connection/{connection}/disconnected"),
                &serde_json::Value::Bool(true),
                None,
            )
            .unwrap();
        let refused = db
            .commit_resume_intent_if_member(account, connection, || true)
            .unwrap();
        assert!(matches!(
            refused,
            crate::model::PauseCommit::MemberDisconnected
        ));

        // The second store removes the connection (its removal transaction
        // deletes the connection-scoped settings too): the commit reports the
        // removal and no orphan `paused` row is left behind.
        other.remove_connection(account, connection).unwrap();
        let removed = db
            .commit_resume_intent_if_member(account, connection, || true)
            .unwrap();
        assert!(matches!(removed, crate::model::PauseCommit::MemberRemoved));
        assert!(
            db.settings(Some(account), &format!("connection/{connection}/paused"))
                .unwrap()
                .is_none()
        );
    }

    /// Cross-connection settings isolation: removing one connection deletes
    /// only its own marker and pause rows and never touches another
    /// connection's values or revisions.
    #[test]
    fn unlink_removes_only_the_targets_connection_scoped_settings() {
        let (_tmp, mut db, account, connection) = connected();
        let other = ConnectionId::new();
        db.set_settings(
            Some(account),
            &format!("connection/{connection}/disconnected"),
            &serde_json::Value::Bool(true),
            None,
        )
        .unwrap();
        db.set_settings(
            Some(account),
            &format!("connection/{connection}/paused"),
            &serde_json::Value::Bool(false),
            None,
        )
        .unwrap();
        db.set_settings(
            Some(account),
            &format!("connection/{other}/disconnected"),
            &serde_json::Value::Bool(true),
            None,
        )
        .unwrap();
        db.set_settings(
            Some(account),
            &format!("connection/{other}/paused"),
            &serde_json::Value::Bool(false),
            None,
        )
        .unwrap();
        let other_marker = db
            .settings(Some(account), &format!("connection/{other}/disconnected"))
            .unwrap()
            .unwrap();
        let other_paused = db
            .settings(Some(account), &format!("connection/{other}/paused"))
            .unwrap()
            .unwrap();

        db.remove_connection(account, connection).unwrap();

        // The target's rows are gone with its connection.
        assert!(
            db.settings(
                Some(account),
                &format!("connection/{connection}/disconnected")
            )
            .unwrap()
            .is_none()
        );
        assert!(
            db.settings(Some(account), &format!("connection/{connection}/paused"))
                .unwrap()
                .is_none()
        );
        // The other connection's rows keep their exact values and revisions.
        let marker = db
            .settings(Some(account), &format!("connection/{other}/disconnected"))
            .unwrap()
            .unwrap();
        let paused = db
            .settings(Some(account), &format!("connection/{other}/paused"))
            .unwrap()
            .unwrap();
        assert_eq!(marker, other_marker);
        assert_eq!(paused, other_paused);
    }

    /// A competing writer over the same database racing the commit's
    /// read/write window never aborts the commit mid-upsert: the write lock
    /// is taken at `BEGIN IMMEDIATE`, so the commit lands one of its typed
    /// dispositions (or a clean serialization failure at its own begin) and
    /// the store is never left with a torn row.
    #[test]
    fn resume_commit_never_aborts_mid_transaction_under_a_competing_writer() {
        let (tmp, mut db, account, connection) = connected();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let stop = stop.clone();
            let path = tmp.path().to_path_buf();
            std::thread::spawn(move || {
                let mut other = Db::open(crate::StatePaths::new(path)).unwrap();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = other.set_settings(
                        Some(account),
                        &format!("connection/{connection}/paused"),
                        &serde_json::Value::Bool(true),
                        None,
                    );
                }
            })
        };
        for _ in 0..50 {
            let outcome = db.commit_resume_intent_if_member(account, connection, || true);
            assert!(
                matches!(
                    outcome,
                    Ok(crate::model::PauseCommit::Written(_)
                        | crate::model::PauseCommit::MemberDisconnected
                        | crate::model::PauseCommit::MemberRemoved
                        | crate::model::PauseCommit::NotAdmitted)
                        | Err(_)
                ),
                "the commit lands a typed disposition or a clean begin failure: {outcome:?}"
            );
            // No torn row: the pause intent is always a well-formed row.
            if let Some(row) = db
                .settings(Some(account), &format!("connection/{connection}/paused"))
                .unwrap()
            {
                assert!(row.revision > 0);
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
    }

    /// A registered writable connection in a fresh database, through the same
    /// setup flow the integration tests drive.
    fn connected() -> (tempfile::TempDir, Db, AccountKey, ConnectionId) {
        let (tmp, mut db, account, setup) = previewed();
        let connection = db.finalize_setup(setup.setup_id).unwrap().connection_id;
        (tmp, db, account, connection)
    }

    #[test]
    fn only_the_accepted_preview_can_finalize() {
        let (tmp, mut db, account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let read_only_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({ "preview_id": read_only_id.to_string() }),
            root.clone(),
            ConnectionMode::ReadOnly,
        )
        .unwrap();
        // A writable preview arrives after the read-only Connect validated
        // its accepted document but before its worker-side finalization.
        let writable_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({ "preview_id": writable_id.to_string() }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();

        let refused = db
            .finalize_setup_preview(
                setup.setup_id,
                read_only_id,
                root.clone(),
                ConnectionMode::ReadOnly,
                0,
                || true,
            )
            .unwrap();
        assert!(refused.is_none());
        assert_eq!(
            db.get_setup(setup.setup_id).unwrap().unwrap().status,
            SetupStatus::Active
        );
        assert!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .is_none(),
            "the stale read-only request installs no mixed-mode connection"
        );

        // The current writable review may finalize only with its own exact
        // identity and credential generation.
        assert!(
            db.finalize_setup_preview(
                setup.setup_id,
                writable_id,
                root.clone(),
                ConnectionMode::Writable,
                1,
                || true,
            )
            .unwrap()
            .is_none()
        );
        let finalized = db
            .finalize_setup_preview(
                setup.setup_id,
                writable_id,
                root,
                ConnectionMode::Writable,
                0,
                || true,
            )
            .unwrap()
            .expect("the current accepted preview finalizes");
        assert_eq!(finalized.mode, Some(ConnectionMode::Writable));
        assert_eq!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .unwrap()
                .mode,
            ConnectionMode::Writable
        );
    }

    #[test]
    fn first_credentials_preserve_accepted_preview_and_finalize_same_review() {
        let (tmp, mut db, account, setup) = previewed();
        let preview_id = SetupId::new();
        let root_item_id = ItemId::new();
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "root_item_id": root_item_id.to_string(),
                "evidence_generation": 0,
                "credential_ref": null,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let credential = CredentialRef("s3-setup-first-operation".to_owned());
        let reviewed = db
            .record_setup_credentials(setup.setup_id, credential.clone())
            .unwrap();
        let preview = reviewed.preview_json.as_ref().unwrap();
        assert_eq!(preview["preview_id"], preview_id.to_string());
        assert_eq!(preview["root_item_id"], root_item_id.to_string());
        assert_eq!(preview["credential_ref"], credential.0);
        assert_eq!(preview["evidence_generation"], 1);
        assert_eq!(reviewed.root_path.as_deref(), Some(root.as_path()));
        assert_eq!(reviewed.mode, Some(ConnectionMode::Writable));

        assert!(
            db.record_probe_evidence_for(
                setup.setup_id,
                1,
                credential.clone(),
                serde_json::json!({"probe": "first"}),
            )
            .unwrap()
            .is_some()
        );
        let finalized = db
            .finalize_setup_preview_probed(
                setup.setup_id,
                ProbedSetupPreview {
                    preview_id,
                    root_path: root,
                    mode: ConnectionMode::Writable,
                    evidence_generation: 1,
                    credential: credential.clone(),
                },
                || true,
            )
            .unwrap()
            .expect("the original preview ID finalizes after first credentials");
        assert_eq!(finalized.credential_ref, Some(credential.clone()));
        assert_eq!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .unwrap()
                .s3_ref,
            Some(credential)
        );
    }

    #[test]
    fn denied_replacement_cannot_inherit_old_probe_or_finalize() {
        let (tmp, mut db, account, setup) = previewed();
        let preview_id = SetupId::new();
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({"preview_id": preview_id.to_string(), "evidence_generation": 0}),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let first = CredentialRef("s3-setup-a".to_owned());
        let denied = CredentialRef("s3-setup-b".to_owned());
        db.record_setup_credentials(setup.setup_id, first.clone())
            .unwrap();
        // A's probe is in flight when B replaces the durable candidate. Its
        // report and finalization both lose the exact generation/reference fence.
        db.record_setup_credentials(setup.setup_id, denied.clone())
            .unwrap();
        assert!(
            db.record_probe_evidence_for(
                setup.setup_id,
                1,
                first.clone(),
                serde_json::json!({"writable": true}),
            )
            .unwrap()
            .is_none()
        );
        assert!(
            db.finalize_setup_preview_probed(
                setup.setup_id,
                ProbedSetupPreview {
                    preview_id,
                    root_path: root,
                    mode: ConnectionMode::Writable,
                    evidence_generation: 1,
                    credential: first,
                },
                || true,
            )
            .unwrap()
            .is_none()
        );
        assert!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .is_none()
        );
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(current.credential_ref, Some(denied));
        assert!(current.probe_evidence_json.is_none());
    }

    #[test]
    fn credential_replacement_invalidates_only_consent_and_preserves_workspace_facts() {
        let (tmp, mut db, _account, setup) = previewed();
        let preview_id = SetupId::new();
        let root_item_id = ItemId::new();
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "evidence_generation": 0,
                "established": true,
                "enable": false,
                "binding_observed": true,
                "root_item_id": root_item_id.to_string(),
                "bootstrap": {"operation_id": OperationId::new().to_string()},
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-setup-old".to_owned()))
            .unwrap();
        let replacement = CredentialRef("s3-setup-corrected".to_owned());
        let current = db
            .record_setup_credentials(setup.setup_id, replacement.clone())
            .unwrap();
        let preview = current.preview_json.as_ref().unwrap();
        assert_eq!(preview["preview_id"], serde_json::Value::Null);
        assert_eq!(preview["established"], true);
        assert_eq!(preview["enable"], false);
        assert_eq!(preview["binding_observed"], true);
        assert_eq!(preview["root_item_id"], root_item_id.to_string());
        assert!(preview.get("bootstrap").is_some());
        assert_eq!(preview["credential_ref"], replacement.0);
        assert_eq!(preview["evidence_generation"], 2);
        assert!(
            db.finalize_setup_preview_probed(
                setup.setup_id,
                ProbedSetupPreview {
                    preview_id,
                    root_path: root,
                    mode: ConnectionMode::Writable,
                    evidence_generation: 1,
                    credential: CredentialRef("s3-setup-old".to_owned()),
                },
                || true,
            )
            .unwrap()
            .is_none(),
            "the invalidated consent can never finalize"
        );
    }

    #[test]
    fn connect_fences_refresh_returned_id_when_second_empty_root_wins_reread() {
        let (tmp, mut db, account, setup) = previewed();
        let first_root = tmp.path().join("first");
        let second_root = tmp.path().join("second");
        std::fs::create_dir(&first_root).unwrap();
        std::fs::create_dir(&second_root).unwrap();
        let first_id = SetupId::new();
        let second_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({"preview_id": first_id.to_string(), "evidence_generation": 0}),
            first_root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({"preview_id": second_id.to_string(), "evidence_generation": 0}),
            second_root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        // Both trees can have identical empty-local fingerprints; identity and
        // root, not plan equality, decide which review may be persisted.
        assert!(
            db.attach_setup_preview_guarded(
                setup.setup_id,
                Some((first_id, 0)),
                serde_json::json!({"preview_id": first_id.to_string(), "evidence_generation": 0}),
                first_root.clone(),
                ConnectionMode::Writable,
            )
            .unwrap()
            .is_none()
        );
        assert!(
            db.finalize_setup_preview(
                setup.setup_id,
                first_id,
                first_root,
                ConnectionMode::Writable,
                0,
                || true,
            )
            .unwrap()
            .is_none()
        );
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(current.root_path.as_deref(), Some(second_root.as_path()));
        assert_eq!(
            current.preview_json.unwrap()["preview_id"],
            second_id.to_string()
        );
        assert!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn re_review_cannot_replace_current_durable_remote_root() {
        let (tmp, mut db, account, setup) = previewed();
        let preview_id = SetupId::new();
        let durable_root = ItemId::new();
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "root_item_id": durable_root.to_string(),
                "evidence_generation": 0,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();
        let replacement_root = ItemId::new();
        let replacement_id = SetupId::new();
        // The preview began before registration observed root X, but its remote
        // read completed with Y. The worker sees X at persistence and refuses Y.
        assert!(
            db.attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": replacement_id.to_string(),
                    "root_item_id": replacement_root.to_string(),
                    "evidence_generation": 0,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .is_none()
        );
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(
            current.preview_json.unwrap()["root_item_id"],
            durable_root.to_string()
        );
        assert_eq!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .unwrap()
                .config_json["root_item_id"],
            durable_root.to_string()
        );
    }

    #[test]
    fn standalone_preview_cannot_overwrite_a_newer_credential_generation() {
        let (tmp, mut db, _account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let old_id = SetupId::new();
        let old_preview = serde_json::json!({
            "preview_id": old_id.to_string(),
            "evidence_generation": 0,
            "marker": "old-pair",
        });
        db.attach_setup_preview_guarded(
            setup.setup_id,
            None,
            old_preview.clone(),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-first".to_owned()))
            .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-replacement".to_owned()))
            .unwrap();
        let new_id = SetupId::new();
        db.attach_setup_preview_guarded(
            setup.setup_id,
            None,
            serde_json::json!({
                "preview_id": new_id.to_string(),
                "evidence_generation": 2,
                "marker": "replacement-pair",
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap()
        .expect("the replacement generation preview persists");

        assert!(
            db.attach_setup_preview_guarded(
                setup.setup_id,
                None,
                old_preview,
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .is_none(),
            "the old pair's slow standalone preview loses its generation fence"
        );
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(
            current.preview_json.unwrap()["preview_id"],
            new_id.to_string()
        );
    }

    #[test]
    fn non_established_credential_replacement_retains_probe_run_without_consent() {
        let (tmp, mut db, _account, setup) = previewed();
        let probe_run = GenerationId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "evidence_generation": 0,
                "established": false,
                "enable": true,
                "probe_run_id": probe_run.to_string(),
                "credential_ref": null,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-denied".to_owned()))
            .unwrap();
        let replaced = db
            .record_setup_credentials(setup.setup_id, CredentialRef("s3-corrected".to_owned()))
            .unwrap();
        let preview = replaced.preview_json.unwrap();
        assert_eq!(preview["probe_run_id"], probe_run.to_string());
        assert!(preview.get("preview_id").is_none());
        assert!(preview.get("bootstrap").is_none());
    }

    #[test]
    fn confirmed_enable_identity_survives_consent_replacement_and_delayed_preview() {
        let (tmp, mut db, _account, setup) = previewed();
        let root_item = ItemId::new();
        let bootstrap = serde_json::json!({
            "operation_id": OperationId::new().to_string(),
            "commit_id": CommitId::new().to_string(),
            "generation_id": GenerationId::new().to_string(),
            "probe_run_id": GenerationId::new().to_string(),
            "created_at": "2026-12-03T00:00:00Z",
        });
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "evidence_generation": 0,
                "established": false,
                "enable": true,
                "binding_observed": false,
                "binding_confirmed": true,
                "root_item_id": root_item.to_string(),
                "bootstrap": bootstrap,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-first".to_owned()))
            .unwrap();
        let replaced = db
            .record_setup_credentials(setup.setup_id, CredentialRef("s3-replacement".to_owned()))
            .unwrap();
        let retained = replaced.preview_json.as_ref().unwrap();
        assert_eq!(retained["preview_id"], serde_json::Value::Null);
        assert_eq!(retained["binding_confirmed"], true);
        assert_eq!(retained["root_item_id"], root_item.to_string());
        assert_eq!(retained["bootstrap"], bootstrap);

        // A standalone scan that started before confirmation has the current
        // credential generation but a new consent ID and no observed binding.
        // It may replace review evidence, never the confirmed remote identity.
        let delayed = db
            .attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "evidence_generation": 2,
                    "established": false,
                    "enable": true,
                    "binding_observed": false,
                    "root_item_id": root_item.to_string(),
                    "bootstrap": bootstrap,
                }),
                root.clone(),
                ConnectionMode::Writable,
            )
            .unwrap()
            .expect("the same-identity delayed review remains current");
        let retained = delayed.preview_json.as_ref().unwrap();
        assert_eq!(retained["binding_confirmed"], true);
        assert_eq!(retained["root_item_id"], root_item.to_string());
        assert_eq!(retained["bootstrap"], bootstrap);
        assert!(
            db.attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "evidence_generation": 2,
                    "root_item_id": ItemId::new().to_string(),
                    "bootstrap": bootstrap,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .is_none(),
            "a delayed preview cannot substitute a different confirmed root"
        );
    }

    #[test]
    fn repair_commit_consumes_only_the_exact_staged_operation() {
        let (tmp, mut db, account, connection) = connected();
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        let operation_a = OperationId::new();
        let operation_b = OperationId::new();
        db.stage_storage_repair_credentials(
            setup.setup_id,
            operation_a,
            CredentialRef("s3-staged-a".to_owned()),
        )
        .unwrap();
        // A connected preview is independent of pending repair input.
        db.attach_setup_preview_guarded(
            setup.setup_id,
            None,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "evidence_generation": 0,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        assert_eq!(
            db.pending_storage_repair_credentials(setup.setup_id)
                .unwrap(),
            Some((operation_a, CredentialRef("s3-staged-a".to_owned())))
        );

        db.stage_storage_repair_credentials(
            setup.setup_id,
            operation_b,
            CredentialRef("s3-staged-b".to_owned()),
        )
        .unwrap();
        let before = db.get_connection(account, connection).unwrap().unwrap();
        assert!(
            db.commit_staged_storage_repair_if(
                connection,
                before.s3_ref.clone(),
                CredentialRef("s3-repair-a".to_owned()),
                serde_json::json!({"candidate": "a"}),
                Some(operation_a),
                || true,
            )
            .unwrap()
            .is_none(),
            "A cannot commit or erase B after B stages during A's probe"
        );
        assert_eq!(
            db.pending_storage_repair_credentials(setup.setup_id)
                .unwrap(),
            Some((operation_b, CredentialRef("s3-staged-b".to_owned())))
        );
        assert_eq!(
            db.get_connection(account, connection)
                .unwrap()
                .unwrap()
                .s3_ref,
            before.s3_ref.clone()
        );

        let committed = db
            .commit_staged_storage_repair_if(
                connection,
                before.s3_ref,
                CredentialRef("s3-repair-b".to_owned()),
                serde_json::json!({"candidate": "b"}),
                Some(operation_b),
                || true,
            )
            .unwrap()
            .expect("B commits its own verified candidate");
        assert_eq!(
            committed.credential_ref,
            Some(CredentialRef("s3-repair-b".to_owned()))
        );
        assert!(
            db.pending_storage_repair_credentials(setup.setup_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejected_worker_admission_preserves_repair_credentials() {
        let (_tmp, mut db, account, connection) = connected();
        let before = db.get_connection(account, connection).unwrap().unwrap();
        let committed = db
            .commit_storage_repair_if(
                connection,
                before.s3_ref.clone(),
                CredentialRef("s3-replacement.cred".to_owned()),
                serde_json::json!({"connection_id": connection.to_string()}),
                || false,
            )
            .unwrap();
        assert!(committed.is_none());
        let after = db.get_connection(account, connection).unwrap().unwrap();
        assert_eq!(after.s3_ref, before.s3_ref);
        assert_eq!(after.config_json, before.config_json);
    }

    #[test]
    fn connected_replay_persists_private_to_public_visibility() {
        let (tmp, mut db, account, connection) = connected();
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        let root_item_id = ItemId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "root_item_id": root_item_id.to_string(),
                "visibility": "private",
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();
        let initial = db.get_connection(account, connection).unwrap().unwrap();
        assert_eq!(initial.config_json["visibility"], "private");
        assert_eq!(
            initial.config_json["visibility_revision"], 1,
            "the connected Private preview advanced the initial observation"
        );

        assert!(
            db.record_connected_visibility_if(connection, true, 1, true, || true)
                .unwrap()
                .1
                .is_some()
        );
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        assert_eq!(setup.preview_json.unwrap()["visibility"], "public");
        assert_eq!(
            db.get_connection(account, connection)
                .unwrap()
                .unwrap()
                .config_json["visibility"],
            "public"
        );
        // Reconciliation cannot reapply the old private review.
        db.reconcile_setup_commits(setup.setup_id).unwrap();
        assert_eq!(
            db.get_connection(account, connection)
                .unwrap()
                .unwrap()
                .config_json["visibility"],
            "public"
        );
    }

    #[test]
    fn stale_visibility_replay_is_rejected_before_and_after_restart() {
        let (tmp, mut db, account, setup) = previewed();
        let connection = setup.connection_id;
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "visibility": "private",
                "visibility_revision": 0,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::ReadOnly,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();

        // A Public preview lands first without granting release consent. The
        // older Private observation still carries revision zero and must not
        // overwrite it or release the runtime.
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "visibility": "public",
                "visibility_revision": 0,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::ReadOnly,
        )
        .unwrap();
        assert!(
            db.record_connected_visibility_if(connection, false, 0, false, || true)
                .unwrap()
                .1
                .is_none()
        );
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        assert_eq!(setup.preview_json.as_ref().unwrap()["visibility"], "public");
        assert_eq!(
            setup.preview_json.as_ref().unwrap()["visibility_revision"],
            1
        );

        drop(db);
        let mut db = Db::open(crate::StatePaths::new(tmp.path().to_path_buf())).unwrap();
        assert!(
            db.record_connected_visibility_if(connection, false, 0, false, || true)
                .unwrap()
                .1
                .is_none()
        );
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        assert_eq!(setup.preview_json.as_ref().unwrap()["visibility"], "public");
        assert_eq!(
            setup.preview_json.as_ref().unwrap()["visibility_revision"],
            1
        );
        let connection = db.get_connection(account, connection).unwrap().unwrap();
        assert_eq!(connection.config_json["visibility"], "public");
        assert_eq!(connection.config_json["visibility_revision"], 1);
        assert!(
            connection
                .config_json
                .get("accepted_visibility_revision")
                .is_none()
        );
        assert_eq!(
            connection.config_json["public_consent_required"], true,
            "the rejected Private replay leaves a durable release block after reopen"
        );
    }

    #[test]
    fn held_connected_preview_cannot_overwrite_newer_public_replay() {
        let (tmp, mut db, account, setup) = previewed();
        let connection = setup.connection_id;
        let root = tmp.path().to_path_buf();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "root_item_id": ItemId::new().to_string(),
                "visibility": "private",
                "visibility_revision": 0,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();
        let held_private = serde_json::json!({
            "preview_id": SetupId::new().to_string(),
            "root_item_id": db.get_setup(setup.setup_id).unwrap().unwrap()
                .preview_json.unwrap()["root_item_id"].clone(),
            "visibility": "private",
            "visibility_revision": 0,
        });

        assert!(
            db.record_connected_visibility_if(connection, true, 0, true, || true)
                .unwrap()
                .1
                .is_some()
        );
        assert!(
            db.attach_setup_preview_guarded(
                setup.setup_id,
                None,
                held_private,
                root.clone(),
                ConnectionMode::Writable,
            )
            .unwrap()
            .is_none(),
            "the held Private preview loses the worker-side visibility CAS"
        );
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(
            current.preview_json.as_ref().unwrap()["visibility"],
            "public"
        );
        assert_eq!(
            current.preview_json.as_ref().unwrap()["visibility_revision"],
            1
        );
        assert!(
            db.record_connected_visibility_if(connection, true, 1, true, || true)
                .unwrap()
                .1
                .is_some(),
            "the next replay still matches the durable revision and succeeds"
        );

        // A fresh connected preview at the now-current revision is accepted
        // and itself advances both journal and connection, preventing two
        // concurrent previews from sharing one visibility observation stamp.
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        let root_item_id = current.preview_json.as_ref().unwrap()["root_item_id"].clone();
        let fresh = db
            .attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "root_item_id": root_item_id,
                    "visibility": "public",
                    "visibility_revision": 2,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .expect("the fresh preview is current");
        assert_eq!(
            fresh.preview_json.as_ref().unwrap()["visibility_revision"],
            3
        );
        assert_eq!(
            db.get_connection(account, connection)
                .unwrap()
                .unwrap()
                .config_json["visibility_revision"],
            3
        );
    }

    #[test]
    fn rejected_settings_admission_performs_no_write() {
        let (_tmp, mut db, account, connection) = connected();
        let scope = format!("connection/{connection}/paused");
        db.set_settings(Some(account), &scope, &serde_json::Value::Bool(true), None)
            .unwrap();
        let before = db.settings(Some(account), &scope).unwrap().unwrap();
        assert!(
            db.set_settings_if(
                account,
                &scope,
                &serde_json::Value::Bool(false),
                Some(before.revision),
                || false,
            )
            .unwrap()
            .is_none()
        );
        let after = db.settings(Some(account), &scope).unwrap().unwrap();
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.value_json, serde_json::Value::Bool(true));
    }

    #[test]
    fn status_evidence_reads_one_baseline_and_scan_snapshot() {
        let (_tmp, mut db, account, connection) = connected();
        let commit = hfdrive_core::ids::CommitId::from_uuid(uuid::Uuid::new_v4()).unwrap();
        db.set_baseline(account, connection, BaselineKind::Observed, Some(commit))
            .unwrap();
        db.begin_scan(account, connection, "status-volume", "status-journal")
            .unwrap();
        let expected_scan = db.complete_scan(account, connection, Some(17)).unwrap();

        let evidence = db.status_evidence(account, connection).unwrap();
        assert_eq!(evidence.baseline, db.baseline(account, connection).unwrap());
        assert_eq!(evidence.scan, Some(expected_scan));
    }

    #[test]
    fn aggregate_counts_keep_pending_files_and_upload_bytes_in_one_snapshot() {
        let (_tmp, mut db, account, connection) = connected();
        let item = ItemId::new();
        let operation = OperationId::new();
        let snapshot = SnapshotId::new();
        {
            let conn = db.account_conn(account).unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            tx.execute(
                "INSERT INTO items (connection_id, item_id, parent_id, name, name_key, kind, revision, content_version_id, deleted, metadata_json)
                 VALUES (?1, ?2, NULL, 'pending.txt', 'pending.txt', 'file', ?3, NULL, 0, '{}')",
                params![connection.as_bytes().as_slice(), item.as_bytes().as_slice(), operation.as_bytes().as_slice()],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO snapshots (connection_id, snapshot_id, path, size, sha256, status, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, 'pending.snap', 4096, NULL, 'ready', 1, 1)",
                params![connection.as_bytes().as_slice(), snapshot.as_bytes().as_slice()],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO outbox (connection_id, operation_id, item_id, observed_generation, intent_json, state, snapshot_id, retry_class, created_at_ms, updated_at_ms)
                 VALUES (?1, ?2, ?3, 1, '{}', 'snapshot_ready', ?4, 'none', 1, 1)",
                params![
                    connection.as_bytes().as_slice(),
                    operation.as_bytes().as_slice(),
                    item.as_bytes().as_slice(),
                    snapshot.as_bytes().as_slice(),
                ],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let (work, storage) = db.aggregate_counts(account, connection).unwrap();
        assert_eq!(work.pending_files, 1);
        assert_eq!(storage.pending_upload_bytes, 4096);
        db.account_conn(account)
            .unwrap()
            .execute(
                "UPDATE outbox SET state = 'complete' WHERE connection_id = ?1 AND operation_id = ?2",
                params![connection.as_bytes().as_slice(), operation.as_bytes().as_slice()],
            )
            .unwrap();
        let (work, storage) = db.aggregate_counts(account, connection).unwrap();
        assert_eq!(work.pending_files, 0);
        assert_eq!(storage.pending_upload_bytes, 0);
    }

    fn create_row(
        connection: ConnectionId,
        action_id: ActionId,
        item_id: ItemId,
        target: &str,
    ) -> LocalAction {
        LocalAction {
            connection_id: connection,
            action_id,
            item_id: Some(item_id),
            kind: LocalActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: None,
            target_path: Some(PathBuf::from(target)),
            recovery_path: None,
            state: LocalActionState::Pending,
        }
    }

    fn rename_row(
        connection: ConnectionId,
        action_id: ActionId,
        item_id: ItemId,
        target: &str,
    ) -> LocalAction {
        LocalAction {
            kind: LocalActionKind::Rename,
            source_path: Some(PathBuf::from("old.txt")),
            ..create_row(connection, action_id, item_id, target)
        }
    }

    /// Sets one journaled row's creation evidence explicitly, so tests hold
    /// `created_at_ms` relationships instead of racing the clock.
    fn set_created_at(db: &mut Db, account: AccountKey, action_id: ActionId, created_at_ms: u64) {
        db.account_conn(account)
            .unwrap()
            .execute(
                "UPDATE local_actions SET created_at_ms = ?2 WHERE action_id = ?1",
                params![
                    action_id.as_bytes().as_slice(),
                    schema::checked_i64(created_at_ms).unwrap()
                ],
            )
            .unwrap();
    }

    fn agreement_row(
        connection: &ConnectionRecord,
        path: &str,
        pending: Option<Option<String>>,
    ) -> PathAgreementRow {
        use hfdrive_core::path_agreement::{
            AgreedDeletion, AgreedState, AgreementBinding, DesiredState, PathAgreement,
            PendingTransition, TransitionEvidence, TransitionKind,
        };
        let path = OrdinaryPath::new(path.to_owned()).unwrap();
        let record = PathAgreement {
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            revision: 1,
            binding: AgreementBinding {
                owner_id: connection.binding.bucket.owner_id.clone(),
                bucket_id: connection.binding.bucket.bucket_id.clone(),
                workspace_id: connection.binding.workspace_id,
                root_id: ItemId::new(),
            },
            path: path.clone(),
            agreed: AgreedState::Deleted(AgreedDeletion {
                item_id: ItemId::new(),
                revision: OperationId::new(),
            }),
            pending: pending.map(|manual_action| PendingTransition {
                operation_id: OperationId::new(),
                kind: TransitionKind::Delete,
                desired: DesiredState::Deleted,
                evidence: TransitionEvidence {
                    candidate: None,
                    destination: None,
                },
                intent: None,
                manual_action,
            }),
        };
        let record_json =
            String::from_utf8(hfdrive_core::path_agreement::to_bytes(&record).unwrap()).unwrap();
        PathAgreementRow {
            connection_id: connection.connection_id,
            path_hash: hfdrive_core::path_agreement::path_hash(&path),
            path,
            record_json,
            revision: 1,
            remote_etag: None,
            staging_json: None,
        }
    }

    fn set_agreement_created_at(
        db: &mut Db,
        account: AccountKey,
        row: &PathAgreementRow,
        created_at_ms: u64,
    ) {
        db.account_conn(account).unwrap().execute(
            "UPDATE path_agreements SET created_at_ms = ?3 WHERE connection_id = ?1 AND path_hash = ?2",
            params![
                row.connection_id.as_bytes().as_slice(),
                row.path_hash.as_bytes().as_slice(),
                schema::checked_i64(created_at_ms).unwrap(),
            ],
        ).unwrap();
    }

    fn replayed(actions: &[LocalAction]) -> Vec<ActionId> {
        actions.iter().map(|action| action.action_id).collect()
    }

    #[test]
    fn manual_actions_are_filtered_ordered_and_bounded_in_sqlite() {
        let (_tmp, mut db, account, connection) = connected();
        let record = db.get_connection(account, connection).unwrap().unwrap();

        // Settled rows and a page's worth of earlier automatic transitions
        // must not consume the manual-action limit or require provider paging.
        for index in 0..30 {
            let settled = agreement_row(&record, &format!("settled/{index}.txt"), None);
            db.insert_path_agreement(account, &settled).unwrap();
            set_agreement_created_at(&mut db, account, &settled, 0);
            let automatic = agreement_row(&record, &format!("automatic/{index}.txt"), Some(None));
            db.insert_path_agreement(account, &automatic).unwrap();
            set_agreement_created_at(&mut db, account, &automatic, 1);
        }

        let mut expected = Vec::new();
        for index in 0..30u64 {
            let action = format!("Remove manual/{index}.txt in the Hub");
            let manual = agreement_row(
                &record,
                &format!("manual/{index}.txt"),
                Some(Some(action.clone())),
            );
            db.insert_path_agreement(account, &manual).unwrap();
            let created_at_ms = 50 + index / 10;
            set_agreement_created_at(&mut db, account, &manual, created_at_ms);
            expected.push((created_at_ms, manual.path_hash, action));
        }
        expected.sort_by_key(|left| (left.0, left.1));
        expected.truncate(25);

        let rows = db
            .list_pending_manual_path_agreements(account, connection, 25)
            .unwrap();
        assert_eq!(rows.len(), 25);
        let actual = rows
            .into_iter()
            .map(|row| {
                let decoded =
                    hfdrive_core::path_agreement::from_bytes(row.row.record_json.as_bytes())
                        .unwrap();
                let action = decoded
                    .pending
                    .and_then(|pending| pending.manual_action)
                    .unwrap();
                (row.created_at_ms, row.row.path_hash, action)
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
        assert!(
            db.list_pending_manual_path_agreements(account, connection, 0)
                .is_err()
        );
    }

    /// The manual page runs on the `path_agreements_pending_manual` partial
    /// index alone: an ordered index search bounded by the display limit, not
    /// a walk of the all-pending index and not a sort of the backlog. An
    /// automatic backlog well beyond the bound stays invisible to the page.
    #[test]
    fn manual_lookup_uses_the_partial_index_with_a_large_automatic_backlog() {
        let (_tmp, mut db, account, connection) = connected();
        let record = db.get_connection(account, connection).unwrap().unwrap();

        // A backlog well beyond the display bound: settled rows and automatic
        // transitions, all older than the manual rows.
        for index in 0..25u64 {
            let settled = agreement_row(&record, &format!("settled/{index}.txt"), None);
            db.insert_path_agreement(account, &settled).unwrap();
            set_agreement_created_at(&mut db, account, &settled, 0);
        }
        for index in 0..90u64 {
            let automatic = agreement_row(&record, &format!("automatic/{index}.txt"), Some(None));
            db.insert_path_agreement(account, &automatic).unwrap();
            set_agreement_created_at(&mut db, account, &automatic, 1);
        }

        let mut expected = Vec::new();
        for index in 0..3u64 {
            let action = format!("Remove manual/{index}.txt in the Hub");
            let manual = agreement_row(
                &record,
                &format!("manual/{index}.txt"),
                Some(Some(action.clone())),
            );
            db.insert_path_agreement(account, &manual).unwrap();
            set_agreement_created_at(&mut db, account, &manual, 100 + index);
            expected.push((100 + index, manual.path_hash, action));
        }

        // The plan of the exact executed statement: an ordered search of the
        // manual partial index, never the all-pending index and never a sort.
        let plan: Vec<String> = {
            let conn = db.account_conn(account).unwrap();
            let mut stmt = conn
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN {}",
                    pending_manual_path_agreements_sql()
                ))
                .unwrap();
            stmt.query_map(params![connection.as_bytes().as_slice(), 25i64], |row| {
                row.get::<_, String>(3)
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        assert!(
            plan.iter()
                .any(|detail| detail.contains("USING INDEX path_agreements_pending_manual")),
            "the manual page must run on the manual partial index, plan: {plan:?}"
        );
        assert!(
            !plan
                .iter()
                .any(|detail| detail.contains("USING INDEX path_agreements_pending (")),
            "the manual page must not walk every pending transition, plan: {plan:?}"
        );
        assert!(
            !plan.iter().any(|detail| detail.contains("TEMP B-TREE")),
            "the partial index must supply the (created_at_ms, path_hash) order, plan: {plan:?}"
        );

        let rows = db
            .list_pending_manual_path_agreements(account, connection, 25)
            .unwrap();
        assert_eq!(
            rows.len(),
            3,
            "backlog rows must not consume the display bound"
        );
        let actual = rows
            .into_iter()
            .map(|row| {
                let decoded =
                    hfdrive_core::path_agreement::from_bytes(row.row.record_json.as_bytes())
                        .unwrap();
                let action = decoded
                    .pending
                    .and_then(|pending| pending.manual_action)
                    .unwrap();
                (row.created_at_ms, row.row.path_hash, action)
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    /// A pending parent create must replay before its descendant even when
    /// the child journaled first with an explicitly older `created_at_ms`:
    /// the ancestor create is promoted into the descendant's slot while the
    /// unrelated create and rename between them keep their exact slots.
    #[test]
    fn a_parent_create_replays_before_a_descendant_with_an_older_timestamp() {
        let (_tmp, mut db, account, connection) = connected();
        let child_action: ActionId = "00000000-0000-4000-8000-000000000002".parse().unwrap();
        let parent_action: ActionId = "00000000-0000-4000-8000-000000000003".parse().unwrap();
        let other_action: ActionId = "00000000-0000-4000-8000-000000000004".parse().unwrap();
        let rename_id: ActionId = "00000000-0000-4000-8000-000000000005".parse().unwrap();
        db.record_local_action(
            account,
            &create_row(
                connection,
                child_action,
                "00000000-0000-4000-8000-000000000002".parse().unwrap(),
                "docs/leaf.txt",
            ),
        )
        .unwrap();
        db.record_local_action(
            account,
            &create_row(
                connection,
                other_action,
                "00000000-0000-4000-8000-000000000004".parse().unwrap(),
                "misc/other.txt",
            ),
        )
        .unwrap();
        db.record_local_action(
            account,
            &rename_row(
                connection,
                rename_id,
                "00000000-0000-4000-8000-000000000005".parse().unwrap(),
                "moved.txt",
            ),
        )
        .unwrap();
        db.record_local_action(
            account,
            &create_row(
                connection,
                parent_action,
                "00000000-0000-4000-8000-000000000003".parse().unwrap(),
                "docs",
            ),
        )
        .unwrap();
        // The child is explicitly older than the parent it depends on.
        set_created_at(&mut db, account, child_action, 1_000);
        set_created_at(&mut db, account, other_action, 1_500);
        set_created_at(&mut db, account, rename_id, 1_750);
        set_created_at(&mut db, account, parent_action, 2_000);
        let expected = vec![parent_action, other_action, rename_id, child_action];
        for actions in [
            db.pending_local_actions(account, connection).unwrap(),
            db.list_local_actions(account, connection, None).unwrap(),
        ] {
            assert_eq!(replayed(&actions), expected);
        }
    }

    /// Parent-first replay must not need registry rows: with tied creation
    /// timestamps — where the `(created_at_ms, action_id)` cursor alone would
    /// name the child first — the journaled target paths order the parent
    /// ahead of its child, and the activity projection keeps its existing
    /// cursor order untouched.
    #[test]
    fn tied_timestamp_creates_replay_parents_first_without_registry_rows() {
        let (_tmp, mut db, account, connection) = connected();
        // Fixed ids: the child sorts before the parent by item and action id.
        let child_action: ActionId = "00000000-0000-4000-8000-000000000002".parse().unwrap();
        let parent_action: ActionId = "00000000-0000-4000-8000-000000000003".parse().unwrap();
        db.record_local_action(
            account,
            &create_row(
                connection,
                child_action,
                "00000000-0000-4000-8000-000000000002".parse().unwrap(),
                "docs/leaf.txt",
            ),
        )
        .unwrap();
        db.record_local_action(
            account,
            &create_row(
                connection,
                parent_action,
                "00000000-0000-4000-8000-000000000003".parse().unwrap(),
                "docs",
            ),
        )
        .unwrap();
        set_created_at(&mut db, account, child_action, 1_000);
        set_created_at(&mut db, account, parent_action, 1_000);
        // No `items` rows exist: registry ancestry can prove nothing, and the
        // journaled target paths must carry the whole order.
        for actions in [
            db.pending_local_actions(account, connection).unwrap(),
            db.list_local_actions(account, connection, None).unwrap(),
        ] {
            assert_eq!(replayed(&actions), vec![parent_action, child_action]);
        }
        let rows = db.list_action_rows(account, connection, None, 10).unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row.action.action_id)
                .collect::<Vec<_>>(),
            vec![child_action, parent_action],
            "the activity projection keeps its (created_at_ms, action_id) cursor order"
        );
    }

    /// Unfiltered history and execution reads order historical creates from
    /// the journaled target paths alone. With the item registry dropped (an
    /// `item_ancestry` walk now fails outright) the reads still succeed and
    /// settle parents first, so N completed creates trigger no N ancestry
    /// queries.
    #[test]
    fn completed_creates_replay_without_registry_ancestry_queries() {
        let (_tmp, mut db, account, connection) = connected();
        // Deepest first, each journaled strictly later than its descendant:
        // creation order alone is child-first throughout.
        let paths = ["a/b/c/d/e", "a/b/c/d", "a/b/c", "a/b", "a", "a/x/y", "a/x"];
        let mut journaled = Vec::new();
        for (index, path) in paths.iter().enumerate() {
            let row = create_row(connection, ActionId::new(), ItemId::new(), path);
            db.record_local_action(account, &row).unwrap();
            // The `a/x` rows stay pending for the execution read below.
            if !matches!(*path, "a/x" | "a/x/y") {
                db.complete_local_action(
                    account,
                    connection,
                    row.action_id,
                    LocalActionState::Applied,
                    None,
                )
                .unwrap();
            }
            set_created_at(
                &mut db,
                account,
                row.action_id,
                1_000 + u64::try_from(index).unwrap() * 100,
            );
            journaled.push(row.action_id);
        }
        // Poison the registry: any ancestry walk would now fail, so reads
        // that still order correctly issue zero statements against `items`.
        db.account_conn(account)
            .unwrap()
            .execute_batch("PRAGMA foreign_keys = OFF; DROP TABLE items;")
            .unwrap();
        assert!(
            db.item_ancestry(account, connection, ItemId::new())
                .is_err(),
            "the registry poison must bite any ancestry walk"
        );
        let history = db.list_local_actions(account, connection, None).unwrap();
        assert_eq!(
            replayed(&history),
            vec![
                journaled[4], // a
                journaled[3], // a/b
                journaled[2], // a/b/c
                journaled[1], // a/b/c/d
                journaled[0], // a/b/c/d/e
                journaled[6], // a/x
                journaled[5], // a/x/y
            ]
        );
        let pending = db.pending_local_actions(account, connection).unwrap();
        assert_eq!(replayed(&pending), vec![journaled[6], journaled[5]]);
    }

    #[test]
    fn dispatched_binding_survives_credential_replacement_and_success_confirmation() {
        let (tmp, mut db, account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let preview_id = SetupId::new();
        let root_item = ItemId::new();
        let bootstrap = serde_json::json!({
            "operation_id": OperationId::new().to_string(),
            "commit_id": CommitId::new().to_string(),
            "generation_id": GenerationId::new().to_string(),
            "probe_run_id": GenerationId::new().to_string(),
            "author_device_id": hfdrive_core::ids::DeviceId::new().to_string(),
            "created_at": "2026-12-03T00:00:00Z",
        });
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "evidence_generation": 0,
                "established": false,
                "enable": true,
                "binding_observed": false,
                "root_item_id": root_item.to_string(),
                "bootstrap": bootstrap,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-old".to_owned()))
            .unwrap();
        let create_operation = OperationId::new();
        assert!(
            db.dispatch_setup_binding(setup.setup_id, preview_id, 1, create_operation)
                .unwrap()
                .is_some()
        );

        // The replacement lands while the guarded PUT is outstanding. It
        // invalidates consent, not the immutable dispatched identity.
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-new".to_owned()))
            .unwrap();
        let replaced = db.get_setup(setup.setup_id).unwrap().unwrap();
        let preview = replaced.preview_json.as_ref().unwrap();
        assert_eq!(preview["preview_id"], serde_json::Value::Null);
        assert_eq!(preview["binding_dispatched"], true);
        assert_eq!(preview["root_item_id"], root_item.to_string());
        assert_eq!(preview["bootstrap"], bootstrap);

        // The successful PUT's confirmation is not fenced to retired consent.
        db.confirm_setup_binding(setup.setup_id).unwrap();
        let delayed = db
            .attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "evidence_generation": 2,
                    "established": false,
                    "enable": true,
                    "binding_observed": false,
                    "root_item_id": root_item.to_string(),
                    "bootstrap": bootstrap,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .unwrap();
        let retained = delayed.preview_json.unwrap();
        assert_eq!(retained["binding_confirmed"], true);
        assert_eq!(retained["binding_dispatched"], true);
        assert_eq!(retained["bootstrap"], bootstrap);
        assert!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn second_connect_cannot_claim_binding_after_first_confirmation() {
        let (tmp, mut db, _account, setup) = previewed();
        let preview_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "evidence_generation": 0,
                "binding_observed": false,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let first = OperationId::new();
        let second = OperationId::new();
        assert!(
            db.dispatch_setup_binding(setup.setup_id, preview_id, 0, first)
                .unwrap()
                .is_some()
        );
        assert!(
            db.dispatch_setup_binding(setup.setup_id, preview_id, 0, second)
                .unwrap()
                .is_none(),
            "the first outstanding claim excludes a second PUT"
        );
        db.confirm_setup_binding_create(setup.setup_id, first)
            .unwrap()
            .expect("the owning create confirms");

        // Removing the remote key does not rewind durable ownership. The
        // provider dispatches PUT only after Some, so this second Connect has
        // no remote effect even with the key now absent.
        assert!(
            db.dispatch_setup_binding(setup.setup_id, preview_id, 0, second)
                .unwrap()
                .is_none()
        );
        let preview = db
            .get_setup(setup.setup_id)
            .unwrap()
            .unwrap()
            .preview_json
            .unwrap();
        assert_eq!(preview["binding_confirmed"], true);
        assert_eq!(preview["binding_create_claim"], serde_json::Value::Null);
    }

    #[test]
    fn unanswered_binding_create_is_not_proven_noncreation() {
        let (tmp, mut db, _account, setup) = previewed();
        let preview_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "evidence_generation": 0,
                "binding_observed": false,
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let interrupted = OperationId::new();
        db.dispatch_setup_binding(setup.setup_id, preview_id, 0, interrupted)
            .unwrap()
            .expect("the create is claimed before its unanswered outcome");
        db.settle_setup_binding_create(setup.setup_id, interrupted, false)
            .unwrap()
            .expect("the unanswered outcome releases only the operation claim");
        let current = db.get_setup(setup.setup_id).unwrap().unwrap();
        let preview = current.preview_json.as_ref().unwrap();
        assert_eq!(preview["binding_create_unanswered"], true);
        assert_eq!(preview["binding_create_rejected"], false);
        assert_ne!(preview["binding_confirmed"], true);
        assert!(
            db.dispatch_setup_binding(setup.setup_id, preview_id, 0, OperationId::new())
                .unwrap()
                .is_none(),
            "an unanswered create is never relabeled as retryable non-creation"
        );
    }

    #[test]
    fn rejected_binding_create_retries_after_credential_replacement_and_review() {
        let (tmp, mut db, _account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let preview_id = SetupId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": preview_id.to_string(),
                "evidence_generation": 0,
                "binding_observed": false,
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let denied = OperationId::new();
        db.dispatch_setup_binding(setup.setup_id, preview_id, 0, denied)
            .unwrap()
            .expect("the first create is claimed");
        db.settle_setup_binding_create(setup.setup_id, denied, true)
            .unwrap()
            .expect("the 403 settles as proven non-creation");
        let rejected = db.get_setup(setup.setup_id).unwrap().unwrap();
        let rejected_preview = rejected.preview_json.as_ref().unwrap();
        assert_eq!(rejected_preview["binding_create_rejected"], true);
        assert_eq!(rejected_preview["binding_create_unanswered"], false);
        assert_ne!(rejected_preview["binding_confirmed"], true);

        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-denied".to_owned()))
            .unwrap();
        db.record_setup_credentials(setup.setup_id, CredentialRef("s3-replacement".to_owned()))
            .unwrap();
        assert_eq!(
            db.get_setup(setup.setup_id)
                .unwrap()
                .unwrap()
                .evidence_generation,
            2
        );
        let fresh_id = SetupId::new();
        let fresh = db
            .attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": fresh_id.to_string(),
                    "evidence_generation": 2,
                    "binding_observed": false,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap()
            .expect("the fresh review keeps the same reservation and rejected outcome");
        assert_eq!(fresh.preview_json.unwrap()["binding_create_rejected"], true);

        let retry = OperationId::new();
        assert!(
            db.dispatch_setup_binding(setup.setup_id, fresh_id, 2, retry)
                .unwrap()
                .is_some(),
            "proven non-creation is retryable after fresh review"
        );
        assert!(
            db.settle_setup_binding_create(setup.setup_id, denied, false)
                .unwrap()
                .is_none(),
            "the old denied operation cannot settle the new claim"
        );
        db.confirm_setup_binding_create(setup.setup_id, retry)
            .unwrap()
            .expect("the replacement credential's create succeeds");
        let confirmed = db.get_setup(setup.setup_id).unwrap().unwrap();
        assert_eq!(confirmed.preview_json.unwrap()["binding_confirmed"], true);
    }

    #[test]
    fn reverse_completing_binding_preview_cannot_erase_established_head() {
        let (tmp, mut db, _account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let root_item = ItemId::new();
        let operation = OperationId::new();
        let commit = CommitId::new();
        let generation = GenerationId::new();
        let bootstrap = serde_json::json!({
            "operation_id": operation.to_string(),
            "commit_id": commit.to_string(),
            "generation_id": generation.to_string(),
            "probe_run_id": GenerationId::new().to_string(),
            "author_device_id": hfdrive_core::ids::DeviceId::new().to_string(),
            "created_at": "2026-12-03T00:00:00Z",
        });
        let binding_only = serde_json::json!({
            "preview_id": SetupId::new().to_string(),
            "evidence_generation": 0,
            "established": false,
            "enable": true,
            "binding_observed": true,
            "binding_confirmed": true,
            "root_item_id": root_item.to_string(),
            "bootstrap": bootstrap,
        });
        db.attach_setup_preview(
            setup.setup_id,
            binding_only.clone(),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();
        let mut with_head = binding_only.clone();
        with_head["preview_id"] = serde_json::json!(SetupId::new().to_string());
        with_head["established"] = serde_json::Value::Bool(true);
        with_head["enable"] = serde_json::Value::Bool(false);
        with_head["head_generation"] = serde_json::json!(generation.to_string());
        with_head["head_commit_id"] = serde_json::json!(commit.to_string());
        db.attach_setup_preview(
            setup.setup_id,
            with_head,
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();

        // The older observation completes last. It may replace review samples,
        // but never the established evidence for the same confirmed binding.
        let mut delayed = binding_only;
        delayed["preview_id"] = serde_json::json!(SetupId::new().to_string());
        let current = db
            .attach_setup_preview(setup.setup_id, delayed, root, ConnectionMode::Writable)
            .unwrap();
        let preview = current.preview_json.unwrap();
        assert_eq!(preview["established"], true);
        assert_eq!(preview["enable"], false);
        assert_eq!(preview["head_generation"], generation.to_string());
        assert_eq!(preview["head_commit_id"], commit.to_string());
        assert_eq!(preview["binding_confirmed"], true);
    }

    #[test]
    fn delayed_empty_preview_cannot_erase_head_only_review() {
        let (tmp, mut db, _account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let generation = GenerationId::new();
        let commit = CommitId::new();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "evidence_generation": 0,
                "enable": false,
                "established": true,
                "binding_observed": false,
                "binding_confirmed": false,
                "binding_dispatched": false,
                "head_generation": generation.to_string(),
                "head_commit_id": commit.to_string(),
            }),
            root.clone(),
            ConnectionMode::Writable,
        )
        .unwrap();

        let delayed = db
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "evidence_generation": 0,
                    "enable": true,
                    "established": false,
                    "binding_observed": false,
                    "binding_confirmed": false,
                    "binding_dispatched": false,
                }),
                root,
                ConnectionMode::Writable,
            )
            .unwrap();
        let preview = delayed.preview_json.unwrap();
        assert_eq!(preview["established"], true);
        assert_eq!(preview["enable"], false);
        assert_eq!(preview["head_generation"], generation.to_string());
        assert_eq!(preview["head_commit_id"], commit.to_string());
    }

    #[test]
    fn read_only_registration_does_not_freeze_peer_completed_binding() {
        let (tmp, mut db, account, setup) = previewed();
        let root = tmp.path().to_path_buf();
        let root_item = ItemId::new();
        let generation = GenerationId::new();
        let commit = CommitId::new();
        let invented = serde_json::json!({"operation_id": OperationId::new().to_string()});
        // Model the legacy marker inferred solely from read-only registration:
        // no binding was observed, yet the old preview called it confirmed and
        // dispatched. Those bits must not freeze the invented bootstrap below.
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "evidence_generation": 0,
                "enable": false,
                "established": true,
                "binding_observed": false,
                "binding_confirmed": true,
                "binding_dispatched": true,
                "root_item_id": root_item.to_string(),
                "bootstrap": invented,
                "head_generation": generation.to_string(),
                "head_commit_id": commit.to_string(),
            }),
            root.clone(),
            ConnectionMode::ReadOnly,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();
        assert!(
            db.get_connection(account, setup.connection_id)
                .unwrap()
                .is_some()
        );

        let peer = serde_json::json!({
            "operation_id": OperationId::new().to_string(),
            "commit_id": CommitId::new().to_string(),
        });
        let reviewed = db
            .attach_setup_preview_guarded(
                setup.setup_id,
                None,
                serde_json::json!({
                    "preview_id": SetupId::new().to_string(),
                    "evidence_generation": 0,
                    "enable": false,
                    "established": true,
                    "binding_observed": true,
                    "binding_confirmed": false,
                    "binding_dispatched": false,
                    "root_item_id": root_item.to_string(),
                    "bootstrap": peer,
                    "head_generation": generation.to_string(),
                    "head_commit_id": commit.to_string(),
                }),
                root,
                ConnectionMode::ReadOnly,
            )
            .unwrap()
            .expect("the real peer binding is not rejected as a replacement of invented IDs");
        let preview = reviewed.preview_json.unwrap();
        assert_eq!(preview["bootstrap"], peer);
        assert_ne!(preview["binding_confirmed"], true);
        assert_ne!(preview["binding_dispatched"], true);
    }

    #[test]
    fn visibility_journal_and_connection_gate_survive_mirror_crash_together() {
        let (tmp, mut db, account, connection) = connected();
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        db.attach_setup_preview(
            setup.setup_id,
            serde_json::json!({
                "preview_id": SetupId::new().to_string(),
                "root_item_id": ItemId::new().to_string(),
                "visibility": "private",
            }),
            tmp.path().to_path_buf(),
            ConnectionMode::Writable,
        )
        .unwrap();
        db.finalize_setup(setup.setup_id).unwrap();
        db.control
            .execute(
                "CREATE TRIGGER fail_public_visibility_mirror BEFORE UPDATE ON setup_registry \
                 BEGIN SELECT RAISE(FAIL, 'injected visibility mirror crash'); END",
                [],
            )
            .unwrap();

        // The account transaction contains both authoritative rows. Failure
        // at the first control mirror therefore cannot split their visibility.
        assert!(
            db.record_connected_visibility_if(connection, true, 1, false, || true)
                .is_err()
        );
        let setup = db.get_setup_by_connection(connection).unwrap().unwrap();
        assert!(!setup.control_committed);
        assert_eq!(setup.preview_json.as_ref().unwrap()["visibility"], "public");
        let gated = db.get_connection(account, connection).unwrap().unwrap();
        assert_eq!(gated.config_json["visibility"], "public");
        assert_eq!(gated.config_json["public_consent_required"], true);
        db.control
            .execute("DROP TRIGGER fail_public_visibility_mirror", [])
            .unwrap();
        drop(db);

        let mut reopened = Db::open(crate::StatePaths::new(tmp.path().to_path_buf())).unwrap();
        let gated = reopened
            .get_connection(account, connection)
            .unwrap()
            .unwrap();
        assert_eq!(gated.config_json["visibility"], "public");
        assert_eq!(gated.config_json["public_consent_required"], true);
        reopened.reconcile_connections().unwrap();
        let gated = reopened
            .get_connection(account, connection)
            .unwrap()
            .unwrap();
        assert_eq!(gated.config_json["visibility"], "public");
        assert_eq!(gated.config_json["public_consent_required"], true);
    }
}
