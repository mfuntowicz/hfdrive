//! The bounded per-path agreement lifecycle of the ordinary sync engine.
//!
//! Every exact ordinary path has at most one shared agreement record at
//! `.hfdrive/sync/entries/<sha256(exact path UTF-8)>.json`, mirrored locally
//! in the account state. This module owns reading, CAS-writing and settling
//! those records: the record's original path and stable binding are verified
//! on every read, every write is guarded by the record's remote strong
//! validator (or its absence), and a pending transition with its durable
//! operation identity is always recorded **before** the transition's effects.
//!
//! The two absent-looking outcomes are never confused: a missing record means
//! the path was never uploaded, while [`AgreedState::Deleted`] is an agreed
//! Hub deletion recorded on purpose. A missing record is never proof of
//! deletion.

use std::path::Path;

use bytes::Bytes;
use hfdrive_core::ids::{
    ConnectionId, ItemId, OperationId, SnapshotId, UploadId, VersionId, WorkspaceId,
};
use hfdrive_core::path_agreement::{
    self, AgreedContent, AgreedDeletion, AgreedState, AgreementBinding, AgreementError,
    CandidateEvidence, DesiredState, DestinationEvidence, PathAgreement, PendingTransition,
    TransitionEvidence, TransitionIntent, TransitionKind,
};
use hfdrive_core::storage::{ObjectRef, OrdinaryPath, Sha256Digest};
use hfdrive_state::{AccountStore, PathAgreementRow, PathAgreementWorkRow, StateError};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::sync::ordinary_remote::{
    OrdinaryGuard, OrdinaryObject, OrdinaryWriteOutcome, SyncRecord,
};
use crate::sync::remote::{RemoteError, RemoteOps};

/// Failure of one ordinary agreement or ordinary-object transition. `Stale`
/// means a CAS lost its race: the caller re-reads and re-decides, never
/// overwrites.
#[derive(Debug, thiserror::Error)]
pub enum OrdinaryError {
    #[error("remote work failed: {0}")]
    Remote(#[from] RemoteError),
    #[error("durable state failed: {0}")]
    State(#[from] StateError),
    #[error("agreement record was rejected: {0}")]
    Agreement(#[from] AgreementError),
    #[error("ordinary overlay planning failed: {0}")]
    Plan(String),
    #[error("reconciliation refused the ordinary overlay: {0}")]
    Rejected(String),
    #[error("the agreement record changed underneath this transition")]
    Stale,
    #[error("the ordinary object changed while it was being imported")]
    SourceChanged,
    #[error("the managed record format is unsupported")]
    Format,
}

impl From<hfdrive_publication::PublicationError> for OrdinaryError {
    fn from(error: hfdrive_publication::PublicationError) -> Self {
        OrdinaryError::Remote(error.into())
    }
}

impl From<crate::sync::ordinary::OrdinaryPlanError> for OrdinaryError {
    fn from(error: crate::sync::ordinary::OrdinaryPlanError) -> Self {
        OrdinaryError::Plan(error.to_string())
    }
}

/// The directory location mutation that carried a child whose own catalog
/// record did not change. Kept in this device's local staging evidence so a
/// lost `HEAD` replays the ancestor move, never a synthetic child mutation
/// whose old and new revisions are equal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AncestorMoveEvidence {
    pub item_id: uuid::Uuid,
    pub parent_id: Option<uuid::Uuid>,
    pub name: String,
    pub prior_path: String,
    pub path: String,
    pub old_revision: uuid::Uuid,
    pub item_revision: uuid::Uuid,
    pub content_operation: uuid::Uuid,
    pub location_operation: uuid::Uuid,
}

/// Provider-owned durable staging/work evidence of one ordinary transition,
/// kept in the mirror row only (never in the shared record). It is what lets
/// an interrupted import or publication resume under the same identities
/// instead of minting fresh ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StagingEvidence {
    pub operation_id: uuid::Uuid,
    pub upload_id: uuid::Uuid,
    pub version_id: uuid::Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<uuid::Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<ObjectRef>,
    /// The strong validator the ordinary object was last verified with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator: Option<String>,
    /// For a conflict-copy import: the validator of the **source** ordinary
    /// key the bytes were read from. The conflict path's own `validator` is
    /// overwritten by its publish, so the source guard a colliding local
    /// create needs is retained separately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_validator: Option<String>,
    /// The exact source bytes the conflict copy preserved, so the source
    /// guard cannot be paired with a later conflicting-copy edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<Sha256Digest>,
    /// The listing modification stamp last observed at this path (the cheap
    /// unchanged-since-agreement filter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    /// The exact catalog identity this transition's catalog mutation carries,
    /// decided before its effects. An interrupted replay reuses it — a
    /// recreated name never mints a second identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<uuid::Uuid>,
    /// The exact identities of this transition's emitted parent directories,
    /// ascending by depth, decided before its effects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_ids: Vec<uuid::Uuid>,
    /// The canonical display timestamp this transition's immutable version
    /// record carries, computed once. A replay renders the exact same bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_time: Option<String>,
    /// The canonical display name this transition's immutable version record
    /// carries — the name the record was minted under, never a later path's
    /// name. Persisted with the timestamp so a replay renders the exact same
    /// bytes and passes the immutable-record conflict check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The exact path this transition's item occupied when the transition
    /// dispatched (its pre-mutation location). A replay checks it against the
    /// identity's current committed location: a peer's committed move in
    /// between is never undone by a re-emission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_path: Option<String>,
    /// The exact catalog operation this transition's catalog mutation carries
    /// (the plan's mutation identity for a publication). A replay re-emits the
    /// very same record, never a re-minted operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_operation: Option<uuid::Uuid>,
    /// The ancestor directory mutation that solely carried this file's move,
    /// when the file has no catalog operation of its own in the batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestor_move: Option<AncestorMoveEvidence>,
    /// True only in this device's local revision-one placeholder written
    /// before the first shared-record create. It never describes a landed
    /// remote record and is cleared by the first mirrored shared revision.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pre_cas_placeholder: bool,
    /// This operation-bound source was journaled before its shared CAS. If
    /// that CAS never landed, the next pass may revalidate and reuse the
    /// source instead of admitting a second copy under a full byte budget.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pre_cas_journal: bool,
    /// While a replacement's shared CAS is undecided, this evidence remains
    /// bound to the operation in the authoritative shared record and carries
    /// the proposed replacement separately. A restart can therefore resume
    /// the shared operation or revalidate the journaled winner without
    /// discarding either operation's immutable identity and staged source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_cas_replacement: Option<Box<StagingEvidence>>,
}

impl StagingEvidence {
    /// True when either the authoritative operation or its undecided pre-CAS
    /// replacement still owns this staged source.
    pub(crate) fn owns_snapshot(&self, snapshot_id: uuid::Uuid) -> bool {
        self.snapshot_id == Some(snapshot_id)
            || self
                .pre_cas_replacement
                .as_ref()
                .is_some_and(|replacement| replacement.snapshot_id == Some(snapshot_id))
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Shared services and cancellation for one agreement operation.
pub(crate) struct AgreementContext<'a, R> {
    state: &'a AccountStore,
    remote: &'a R,
    connection: ConnectionId,
    cancel: &'a CancellationToken,
}

impl<'a, R> AgreementContext<'a, R> {
    pub(crate) fn new(
        state: &'a AccountStore,
        remote: &'a R,
        connection: ConnectionId,
        cancel: &'a CancellationToken,
    ) -> Self {
        Self {
            state,
            remote,
            connection,
            cancel,
        }
    }
}

/// One loaded agreement: the shared record, the strong validator its remote
/// record object was last observed with, and this device's staging evidence.
#[derive(Debug, Clone)]
pub(crate) struct AgreementWork {
    pub record: PathAgreement,
    pub etag: Option<String>,
    pub staging: Option<StagingEvidence>,
}

/// A local-only journal placeholder is evidence of remote absence at the
/// decision, not a shared record that can tie or overwrite a peer's revision.
fn is_pre_cas_placeholder(work: &AgreementWork) -> bool {
    work.record.revision == 1
        && work.record.pending.is_none()
        && work.etag.is_none()
        && work
            .staging
            .as_ref()
            .is_some_and(|staging| staging.pre_cas_placeholder)
}

/// The stable binding one connection's agreement records are scoped to.
pub(crate) fn binding(
    owner_id: hfdrive_core::storage::OwnerId,
    bucket_id: hfdrive_core::storage::BucketId,
    workspace: WorkspaceId,
    root_item: ItemId,
) -> AgreementBinding {
    AgreementBinding {
        owner_id,
        bucket_id,
        workspace_id: workspace,
        root_id: root_item,
    }
}

fn row_for(
    connection: ConnectionId,
    path: &OrdinaryPath,
    record: &PathAgreement,
    etag: Option<String>,
    staging: Option<&StagingEvidence>,
) -> Result<PathAgreementRow, OrdinaryError> {
    let record_json =
        String::from_utf8(path_agreement::to_bytes(record)?).map_err(|_| OrdinaryError::Format)?;
    Ok(PathAgreementRow {
        connection_id: connection,
        path: path.clone(),
        path_hash: path_agreement::path_hash(path),
        record_json,
        revision: record.revision,
        remote_etag: etag,
        staging_json: staging
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| OrdinaryError::Format)?,
    })
}

pub(crate) fn decode_work(row: &PathAgreementWorkRow) -> Result<AgreementWork, OrdinaryError> {
    let record = path_agreement::from_bytes(row.row.record_json.as_bytes())?;
    Ok(AgreementWork {
        record,
        etag: row.row.remote_etag.clone(),
        staging: row
            .row
            .staging_json
            .clone()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| OrdinaryError::Format)?,
    })
}

/// The settled deletion state of one record: agreed deleted with no pending
/// transition of its own. A record with a pending transition is never settled,
/// whatever its agreed state.
fn settled_deletion(record: &PathAgreement) -> Option<&AgreedDeletion> {
    if record.pending.is_some() {
        return None;
    }
    match &record.agreed {
        AgreedState::Deleted(deletion) => Some(deletion),
        AgreedState::Present(_) => None,
    }
}

/// True when the stored mirror is this device's validated local settlement of
/// exactly the shared record now re-read: one local record step past the
/// shared revision, still bound to that record object's strong validator,
/// carrying the settled deletion of the shared record's exact item and no
/// pending transition. Only a removal is ever settled this way: the shared
/// record's pending transition must be the Delete or RenameCleanup this
/// settlement retires (under its own durable operation identity), or the
/// record must be the historical Present agreement a committed tombstone or
/// move retired. An Adopt, Publish or Restore pending record is never covered
/// — its transition is never suppressed — and a shared record that moved to a
/// different revision, validator, item or operation is never claimed either.
fn local_settlement_of(
    stored: &AgreementWork,
    shared: &PathAgreement,
    shared_etag: Option<&str>,
) -> bool {
    if stored.record.revision != shared.revision.saturating_add(1) {
        return false;
    }
    // The settlement is bound to the unchanged strong validator of the exact
    // shared record object. The production read-only native record path
    // carries no validator at all ("none is ever fabricated"), and there the
    // exact record content below is the equally narrow durable proof: the same
    // revision step, the same settled shape, the same item and the same
    // retired operation identity. Anything else — a changed validator, or
    // mixed presence as a transport starts or stops reporting one — falls back
    // to the shared evidence; its pending transition is never suppressed by an
    // unbound mirror row.
    match (stored.etag.as_deref(), shared_etag) {
        (Some(bound), Some(observed)) if bound == observed => {}
        (None, None) => {}
        _ => return false,
    }
    let Some(deletion) = settled_deletion(&stored.record) else {
        return false;
    };
    let AgreedState::Present(content) = &shared.agreed else {
        return false;
    };
    if deletion.item_id != content.item_id {
        return false;
    }
    match shared.pending.as_ref() {
        Some(pending) => {
            matches!(
                pending.kind,
                TransitionKind::Delete | TransitionKind::RenameCleanup
            ) && deletion.revision == pending.operation_id
        }
        // A historical Present agreement settles under the committed proof's
        // operation, which the shared record alone cannot reconstruct.
        None => true,
    }
}

/// Loads the agreement of one exact path from the shared remote record and
/// re-mirrors it locally. Decisions are never made against a stale mirror:
/// the shared record is the truth and the local row is a cache (plus this
/// device's own durable staging evidence). A missing remote record **and** a
/// missing row mean the path was never uploaded — never a deletion. A record
/// that disagrees with its entry key or with this connection's binding is
/// rejected, never repaired.
pub(crate) async fn load<R: RemoteOps>(
    state: &AccountStore,
    remote: &R,
    connection: ConnectionId,
    binding: &AgreementBinding,
    path: &OrdinaryPath,
    cancel: &CancellationToken,
) -> Result<Option<AgreementWork>, OrdinaryError> {
    let stored = state.path_agreement(connection, path.clone()).await?;
    let Some((record, etag)) = read_remote(remote, path, binding, cancel).await? else {
        // The shared record is absent. This device's mirror may still hold
        // one — its durable staging evidence and operation identity survive,
        // and absence of a remote record is never proof of anything. The
        // mirrored record stands until a CAS decides otherwise.
        return match stored {
            Some(row) => {
                let work = decode_work(&row)?;
                work.record
                    .check_key_and_binding(path_agreement::entry_key(path).as_str(), binding)?;
                Ok(Some(work))
            }
            None => Ok(None),
        };
    };
    if let Some(existing) = &stored
        && existing.row.revision > record.revision
    {
        // The local mirror stepped one revision past the shared record: only
        // this device's own local settlement of a removal does that. While the
        // shared record is unchanged — the same strong validator and the same
        // revision the settlement was proved against — the settlement stands
        // and survives every reload; the shared record's old pending record is
        // never restored over it. A shared record that moved is never erased:
        // its own state is followed without a mirror write (which could only
        // move the mirror backwards) until it advances past the local row
        // again.
        let work = decode_work(existing)?;
        work.record
            .check_key_and_binding(path_agreement::entry_key(path).as_str(), binding)?;
        return Ok(Some(
            if local_settlement_of(&work, &record, etag.as_deref()) {
                work
            } else {
                // The mirror cannot follow this shared record yet, so the row's
                // evidence is never attached to it: staging of the row's own
                // operation must not authorize or resume a different shared
                // pending transition. The durable evidence stays in the row and is
                // revalidated (and retired if unowned) once the mirror can follow
                // the shared record again.
                AgreementWork {
                    record,
                    etag,
                    staging: None,
                }
            },
        ));
    }
    let staging = stored
        .as_ref()
        .and_then(|row| row.row.staging_json.clone())
        .map(|value| serde_json::from_value(value).map_err(|_| OrdinaryError::Format))
        .transpose()?;
    let same_decision_revision = stored.as_ref().is_some_and(|row| {
        row.row.revision == record.revision
            && decode_work(row).is_ok_and(|stored| stored.record == record)
    });
    let staging = owned_staging(state, connection, &record, staging, same_decision_revision).await;
    let work = AgreementWork {
        record,
        etag: etag.clone(),
        staging,
    };
    let mut mirror_record = work.record.clone();
    if stored.is_none() {
        if let Some(pending) = mirror_record.pending.as_mut()
            && matches!(
                pending.kind,
                TransitionKind::Delete | TransitionKind::RenameCleanup
            )
        {
            // A shared marker is not local proof that removal is safe. Hide a
            // first-seen cleanup instruction until this device verifies its
            // exact source and destination premises; an interruption in that
            // interval therefore cannot leave a destructive status row.
            pending.manual_action = None;
        }
    } else if let Some(existing) = &stored {
        let existing = decode_work(existing)?;
        if let Some(shared) = mirror_record.pending.as_mut().filter(|pending| {
            matches!(
                pending.kind,
                TransitionKind::Delete | TransitionKind::RenameCleanup
            )
        }) {
            // A cleanup operation first seen on an existing settled mirror is
            // just as unproven as one on a brand-new row. Keep it hidden until
            // this device revalidates the exact object premises. An already
            // visible projection of the same operation remains visible; a
            // locally suppressed one stays suppressed across shared revisions.
            // The returned `work` still carries the shared evidence.
            let locally_proven = existing.record.pending.as_ref().is_some_and(|local| {
                local.operation_id == shared.operation_id && local.manual_action.is_some()
            });
            if !locally_proven {
                shared.manual_action = None;
            }
        }
    }
    let row = row_for(
        connection,
        path,
        &mirror_record,
        etag,
        work.staging.as_ref(),
    )?;
    match &stored {
        None => {
            match state.insert_path_agreement(row).await {
                Ok(_) => {}
                // Another local writer mirrored the same record first: the
                // mirror is the same shared record, so re-read it.
                Err(StateError::RevisionMismatch { .. }) => {
                    let row = state
                        .path_agreement(connection, path.clone())
                        .await?
                        .ok_or(OrdinaryError::Stale)?;
                    let work = decode_work(&row)?;
                    work.record
                        .check_key_and_binding(path_agreement::entry_key(path).as_str(), binding)?;
                    return Ok(Some(work));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Some(existing) => {
            // A pre-CAS journal is a local revision-one placeholder, not a
            // shared revision that may be rewritten at the same number. A
            // crash can therefore reopen onto the operation it journaled (or
            // a peer's first record) at revision one. Use the authoritative
            // remote record now and leave the placeholder until the next
            // shared revision advances the mirror legally.
            if existing.row.revision == row.revision && existing.row.record_json != row.record_json
            {
                if is_pre_cas_placeholder(&decode_work(existing)?) {
                    return Ok(Some(work));
                }
                // A read-only device may have projected only the cleanup
                // instruction locally. Keep that suppression in the durable
                // status row until object verification completes; the shared
                // record remains the evidence being revalidated, not proof
                // that the action is currently safe. Any other same-revision
                // record difference stays invalid.
                let existing_work = decode_work(existing)?;
                let shared_withdrew = existing_work
                    .record
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.manual_action.is_some())
                    && work
                        .record
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.manual_action.is_none());
                if shared_withdrew {
                    // Withdrawal is safe to apply immediately; only restoring
                    // a previously suppressed action waits for object proof.
                    state
                        .project_path_agreement_manual_action(row, existing.row.revision)
                        .await?;
                } else if settled_deletion(&existing_work.record).is_some() {
                    // The mirror row holds this device's local settlement of
                    // the previous shared record while a peer rewrote the
                    // record at the same revision. The mirror may only ever
                    // advance its revision, so two different same-revision
                    // records can never be merged here. A peer record that
                    // carries no pending transition leaves the work counts
                    // coherent as they stand and is followed as the truth; one
                    // carrying work this settled row cannot count is failed
                    // closed — its pending transition is never suppressed
                    // behind a settled mirror row — and the mirror follows the
                    // shared record forward again as soon as it advances past
                    // the local row.
                    if work.record.pending.is_none() {
                        return Ok(Some(work));
                    }
                    return Err(OrdinaryError::Format);
                } else {
                    let mut expected = work.record.clone();
                    if let Some(pending) = expected.pending.as_mut() {
                        pending.manual_action = existing_work
                            .record
                            .pending
                            .as_ref()
                            .and_then(|pending| pending.manual_action.clone());
                    }
                    if expected != existing_work.record {
                        return Err(OrdinaryError::Format);
                    }
                }
            } else {
                // The mirror follows the shared record forward; this device's
                // staging evidence is carried over unchanged.
                state
                    .update_path_agreement(row, existing.row.revision)
                    .await?;
            }
        }
    }
    Ok(Some(work))
}

/// The staging evidence that still belongs to this device's own pending
/// operation of the record. A record that settled (or whose pending transition
/// is a peer's) no longer owns the operation the staged work names: the staged
/// snapshot is dead weight and retires here — its staged bytes are physically
/// released — and no stale evidence is carried into any decision. A pre-CAS
/// journal is the exception only while the remote record is still the exact
/// decision revision it was journaled against.
async fn owned_staging(
    state: &AccountStore,
    connection: ConnectionId,
    record: &PathAgreement,
    staging: Option<StagingEvidence>,
    same_decision_revision: bool,
) -> Option<StagingEvidence> {
    let mut staging = staging?;
    let owned = record
        .pending
        .as_ref()
        .is_some_and(|pending| pending.operation_id.as_uuid() == &staging.operation_id);
    if owned {
        // A replacement journal belongs only to the exact decision revision.
        // If the shared operation advanced independently, its own binding can
        // survive but the proposed replacement must be re-decided.
        if !same_decision_revision
            && let Some(replacement) = staging.pre_cas_replacement.take()
            && let Some(snapshot_id) = replacement.snapshot_id
        {
            retire_staged_snapshot(state, connection, snapshot_id).await;
        }
        return Some(staging);
    }
    if let Some(replacement) = staging.pre_cas_replacement.as_ref()
        && record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.operation_id.as_uuid() == &replacement.operation_id)
    {
        // The replacement CAS landed before the interruption. The previous
        // operation's source is now dead; resume from the landed binding.
        if let Some(snapshot_id) = staging.snapshot_id {
            retire_staged_snapshot(state, connection, snapshot_id).await;
        }
        let mut replacement = staging
            .pre_cas_replacement
            .take()
            .expect("the matched replacement is present");
        replacement.pre_cas_replacement = None;
        return Some(*replacement);
    }
    if same_decision_revision && staging.pre_cas_journal {
        // With no surviving local evidence for the shared operation, the
        // proposed operation is the only staged binding. Keep it long enough
        // to revalidate the ordinary winner; never confuse its operation ID
        // with the shared record's operation.
        return Some(staging);
    }
    if let Some(snapshot_id) = staging.snapshot_id {
        retire_staged_snapshot(state, connection, snapshot_id).await;
    }
    if let Some(replacement) = staging.pre_cas_replacement.take()
        && let Some(snapshot_id) = replacement.snapshot_id
    {
        retire_staged_snapshot(state, connection, snapshot_id).await;
    }
    if staging.source_validator.is_some() {
        // A conflict copy's source-key guard must outlive settlement: the
        // colliding local create still has to replace that exact source key
        // on a later round. Keep the settled staging metadata but no staged
        // bytes; ordinary transition ownership is already settled.
        staging.snapshot_id = None;
        staging.object = None;
        return Some(staging);
    }
    None
}

/// Reads and fully validates the shared remote record of one exact path.
/// Returns the record plus the strong validator of its record object; the
/// two always come from the one GET body+ETag response.
async fn read_remote<R: RemoteOps>(
    remote: &R,
    path: &OrdinaryPath,
    binding: &AgreementBinding,
    cancel: &CancellationToken,
) -> Result<Option<(PathAgreement, Option<String>)>, OrdinaryError> {
    let Some(record): Option<SyncRecord> = remote.read_sync_record(path, cancel).await? else {
        return Ok(None);
    };
    let parsed = path_agreement::from_bytes(&record.bytes)?;
    parsed.check_key_and_binding(path_agreement::entry_key(path).as_str(), binding)?;
    Ok(Some((
        parsed,
        record.validator.map(|etag| etag.as_str().to_owned()),
    )))
}

/// Builds the next record revision of one path: the same exact path and
/// binding, one revision forward, with the supplied settled state and
/// optional pending transition. A pending transition reuses the durable
/// operation identity of the unfinished transition it continues — never a
/// freshly minted one.
pub(crate) fn next_record(
    previous: Option<&AgreementWork>,
    path: &OrdinaryPath,
    binding: &AgreementBinding,
    agreed: AgreedState,
    pending: Option<PendingTransition>,
) -> Result<PathAgreement, OrdinaryError> {
    let revision = previous
        .map(|work| work.record.revision)
        .unwrap_or(0)
        .saturating_add(1);
    let record = PathAgreement {
        schema_version: hfdrive_core::format::SCHEMA_VERSION,
        revision,
        binding: binding.clone(),
        path: path.clone(),
        agreed,
        pending,
    };
    record.validate()?;
    record.check_key_and_binding(path_agreement::entry_key(path).as_str(), binding)?;
    Ok(record)
}

/// The durable identity one pending transition reuses across interruptions:
/// the unfinished transition already recorded for this path that is **this
/// device's own observed operation**, with the same kind **and** exact desired
/// content, or a freshly minted operation otherwise — a superseded
/// transition, or one another device recorded, never keeps an identity this
/// device did not dispatch. An evidence-free observed-absence deletion is the
/// exception: it records no peer write or staged source, so a worker that
/// directly reproves the absence continues the same catalog tombstone.
pub(crate) fn transition_operation(
    previous: Option<&AgreementWork>,
    kind: TransitionKind,
    desired: &DesiredState,
) -> OperationId {
    if let Some(pending) = previous
        .and_then(|work| work.record.pending.as_ref())
        .filter(|pending| {
            kind == TransitionKind::Delete
                && *desired == DesiredState::Deleted
                && observed_absence_delete(pending)
        })
    {
        return pending.operation_id;
    }
    resumed(previous, kind, desired)
        .map(|pending| pending.operation_id)
        .unwrap_or_default()
}

/// True only for the deletion transition installed after directly observing
/// an ordinary key absent. Unlike a manual deletion, it carries no source
/// bytes, destination guard, staged write or removal instruction. Its durable
/// operation identifies only the catalog tombstone, which any worker may
/// reprove without taking over a peer's ordinary write.
pub(crate) fn observed_absence_delete(pending: &PendingTransition) -> bool {
    pending.kind == TransitionKind::Delete
        && pending.desired == DesiredState::Deleted
        && pending.evidence.candidate.is_none()
        && pending.evidence.destination.is_none()
        && pending.intent.is_none()
        && pending.manual_action.is_none()
}

/// True when the recorded pending transition is **this device's own observed
/// operation**: this device's durable staging evidence names exactly that
/// operation identity, because the identity was stamped into the staging
/// before the transition's effects were dispatched. Another device's
/// transition is never this device's operation, whatever its kind and bytes.
pub(crate) fn observed_by_us(work: &AgreementWork, pending: &PendingTransition) -> bool {
    work.staging
        .as_ref()
        .is_some_and(|staging| staging.operation_id == *pending.operation_id.as_uuid())
}

/// The one recorded pending transition a new transition of this exact kind
/// and desired content continues — and therefore the **only** transition
/// whose frozen evidence may authorize a resumed write. It must be this
/// device's own observed operation (bound through this device's staging
/// evidence): any other recorded transition (another device's work in flight,
/// a superseded one) is never resumed, never inherited by kind and bytes
/// alone, never settled on its behalf, and never authorizes a replacement.
pub(crate) fn resumed<'a>(
    previous: Option<&'a AgreementWork>,
    kind: TransitionKind,
    desired: &DesiredState,
) -> Option<&'a PendingTransition> {
    let work = previous?;
    let pending = work.record.pending.as_ref()?;
    (observed_by_us(work, pending) && pending.kind == kind && pending.desired == *desired)
        .then_some(pending)
}

/// One CAS write of the shared record plus its local mirror. The remote write
/// is guarded by the record object's preserved strong validator (or its
/// absence); the mirror write is CAS on the stored local revision. An
/// ambiguous remote answer is settled by reading the record object back and
/// comparing exact bytes — never by replaying the write blindly.
async fn commit<R: RemoteOps>(
    ctx: &AgreementContext<'_, R>,
    path: &OrdinaryPath,
    previous: Option<&AgreementWork>,
    record: &PathAgreement,
    staging: Option<&StagingEvidence>,
) -> Result<AgreementWork, OrdinaryError> {
    let bytes = Bytes::from(path_agreement::to_bytes(record)?);
    let guard = match previous.and_then(|work| work.etag.as_ref()) {
        Some(etag) => {
            let etag = hfdrive_publication::OpaqueEtag::new(etag.clone())
                .map_err(|_| OrdinaryError::Format)?;
            OrdinaryGuard::Replace(etag)
        }
        None => OrdinaryGuard::Create,
    };
    match ctx
        .remote
        .write_sync_record(path, guard, bytes.clone(), ctx.cancel)
        .await?
    {
        OrdinaryWriteOutcome::Committed(object) => {
            mirror(
                ctx.state,
                ctx.connection,
                path,
                previous,
                record,
                Some(object.validator),
                staging,
            )
            .await
        }
        OrdinaryWriteOutcome::PreconditionFailed => Err(OrdinaryError::Stale),
        OrdinaryWriteOutcome::Ambiguous => {
            // The dispatched write may or may not have landed. Settle the
            // unknown by the record object's actual bytes.
            let current = read_remote(ctx.remote, path, &record.binding, ctx.cancel).await?;
            match current {
                Some((found, etag)) if found == *record => {
                    mirror(
                        ctx.state,
                        ctx.connection,
                        path,
                        previous,
                        record,
                        etag,
                        staging,
                    )
                    .await
                }
                _ => Err(OrdinaryError::Stale),
            }
        }
    }
}

async fn mirror(
    state: &AccountStore,
    connection: ConnectionId,
    path: &OrdinaryPath,
    previous: Option<&AgreementWork>,
    record: &PathAgreement,
    etag: Option<String>,
    staging: Option<&StagingEvidence>,
) -> Result<AgreementWork, OrdinaryError> {
    retire_dropped_snapshot(
        state,
        connection,
        previous.and_then(|work| work.staging.as_ref()),
        staging,
    )
    .await;
    let row = row_for(connection, path, record, etag, staging)?;
    let work = AgreementWork {
        record: record.clone(),
        etag: row.remote_etag.clone(),
        staging: staging.cloned(),
    };
    match previous {
        None => match state.insert_path_agreement(row).await {
            Ok(_) => Ok(work),
            Err(StateError::RevisionMismatch { .. }) => Err(OrdinaryError::Stale),
            Err(error) => Err(error.into()),
        },
        Some(previous) => {
            state
                .update_path_agreement(row, previous.record.revision)
                .await?;
            Ok(work)
        }
    }
}

/// Records the durable staging/work evidence of one transition at the same
/// record revision (legal mirror-only update). Called before each external
/// effect so an interruption resumes the same identities and staged work. A
/// staged snapshot the new evidence no longer carries is retired: its staged
/// bytes are physically released so occupancy returns to baseline.
pub(crate) async fn record_staging(
    state: &AccountStore,
    connection: ConnectionId,
    path: &OrdinaryPath,
    work: &AgreementWork,
    staging: &StagingEvidence,
) -> Result<AgreementWork, OrdinaryError> {
    retire_dropped_snapshot(state, connection, work.staging.as_ref(), Some(staging)).await;
    let mut mirror_record = work.record.clone();
    if let Some(stored) = state.path_agreement(connection, path.clone()).await?
        && stored.row.revision == work.record.revision
    {
        let stored = decode_work(&stored)?;
        if let (Some(local), Some(shared)) = (
            stored.record.pending.as_ref(),
            mirror_record.pending.as_mut(),
        ) && local.operation_id == shared.operation_id
            && local.manual_action.is_none()
        {
            shared.manual_action = None;
        }
    }
    let row = row_for(
        connection,
        path,
        &mirror_record,
        work.etag.clone(),
        Some(staging),
    )?;
    let row = state
        .update_path_agreement(row, work.record.revision)
        .await?;
    decode_work(&row)
}

/// Updates only this device's mirror of a cleanup instruction. Read-only
/// connections use this to suppress an instruction whose destination safety
/// is not currently proven (and to restore it once reproven) without writing
/// the shared record. The next shared-record load revalidates the premise
/// again; this is a local projection, never remote settlement.
pub(crate) async fn mirror_manual_action(
    state: &AccountStore,
    connection: ConnectionId,
    path: &OrdinaryPath,
    work: &AgreementWork,
    manual_action: Option<String>,
) -> Result<AgreementWork, OrdinaryError> {
    let mut record = work.record.clone();
    let pending = record.pending.as_mut().ok_or(OrdinaryError::Format)?;
    // Even when this equals the shared marker, the local row may still carry
    // an earlier suppression preserved by `load`. Project only now, after the
    // caller's object checks have proved the current premise.
    pending.manual_action = manual_action;
    record.validate()?;
    let row = row_for(
        connection,
        path,
        &record,
        work.etag.clone(),
        work.staging.as_ref(),
    )?;
    let row = match state
        .project_path_agreement_manual_action(row, work.record.revision)
        .await
    {
        Ok(row) => row,
        // The mirror row moved underneath this projection (it may hold this
        // device's local settlement a revision ahead of the shared record):
        // the projection is moot this round and is re-decided against a fresh
        // load, never forced onto the moved row.
        Err(StateError::RevisionMismatch { .. }) => return Err(OrdinaryError::Stale),
        Err(error) => return Err(error.into()),
    };
    decode_work(&row)
}

/// Retires one staged snapshot this device's evidence no longer carries:
/// the transition that staged it settled or was superseded. The retirement
/// ladder is `Ready -> Consumed -> Released`; the staged file is physically
/// removed between the two steps and its removal is recorded, so the
/// connection's staging occupancy returns to baseline. Retirement is
/// bookkeeping cleanup: a failure is logged and never fails the transition
/// that already superseded these bytes.
async fn retire_dropped_snapshot(
    state: &AccountStore,
    connection: ConnectionId,
    previous: Option<&StagingEvidence>,
    next: Option<&StagingEvidence>,
) {
    let Some(previous) = previous else {
        return;
    };
    for previous in [Some(previous), previous.pre_cas_replacement.as_deref()]
        .into_iter()
        .flatten()
    {
        let Some(snapshot_id) = previous.snapshot_id else {
            continue;
        };
        if [
            next,
            next.and_then(|staging| staging.pre_cas_replacement.as_deref()),
        ]
        .into_iter()
        .flatten()
        .any(|next| next.snapshot_id == Some(snapshot_id))
        {
            continue;
        }
        retire_staged_snapshot(state, connection, snapshot_id).await;
    }
}

/// Retires one staged snapshot: consumed once its transition no longer needs
/// it, then its staged bytes are removed and the release is recorded.
pub(crate) async fn retire_staged_snapshot(
    state: &AccountStore,
    connection: ConnectionId,
    snapshot_id: uuid::Uuid,
) {
    let Ok(snapshot_id) = SnapshotId::from_uuid(snapshot_id) else {
        return;
    };
    match state
        .retire_snapshot_consumed(connection, snapshot_id)
        .await
    {
        Ok(record) => {
            if let Err(error) = std::fs::remove_file(&record.path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(%error, snapshot = %snapshot_id.as_uuid(), "staged snapshot file could not be released");
                return;
            }
            if let Err(error) = state
                .retire_snapshot_released(connection, snapshot_id)
                .await
            {
                tracing::warn!(%error, snapshot = %snapshot_id.as_uuid(), "staged snapshot release could not be recorded");
            }
        }
        Err(error) => {
            tracing::warn!(%error, snapshot = %snapshot_id.as_uuid(), "staged snapshot could not be retired");
        }
    }
}

/// Journals a content transition's operation-bound item, version and source
/// in this device's mirror before the shared pending-record CAS is dispatched.
/// The local row
/// stays at the decision's shared state (or a valid revision-one placeholder
/// for a first record), so a failed CAS is never mistaken for a landed remote
/// pending record. If the process stops after the remote CAS but before the
/// normal mirror update, the reopened remote pending operation matches this
/// evidence and resumes the same staged source.
pub(crate) async fn journal_transition(
    state: &AccountStore,
    connection: ConnectionId,
    path: &OrdinaryPath,
    decided: Option<&AgreementWork>,
    record: &PathAgreement,
    staging: &StagingEvidence,
) -> Result<AgreementWork, OrdinaryError> {
    let stored = state.path_agreement(connection, path.clone()).await?;
    let placeholder = match &stored {
        Some(row) => {
            let work = decode_work(row)?;
            is_pre_cas_placeholder(&work).then_some(work)
        }
        None => None,
    };
    let mut journal = placeholder
        .as_ref()
        .or(decided)
        .map(|work| work.record.clone())
        .unwrap_or_else(|| record.clone());
    // Reopening a revision-one remote record above its local placeholder
    // updates only the placeholder's staging. The next shared revision will
    // replace the placeholder itself; a same-revision record rewrite would
    // violate the mirror's monotonicity invariant.
    journal.pending = if placeholder.is_some() {
        None
    } else {
        decided.and_then(|work| work.record.pending.clone())
    };
    let etag = if placeholder.is_some() {
        None
    } else {
        decided.and_then(|work| work.etag.clone())
    };
    // A withdrawal already projected locally must survive every later
    // pre-CAS journal for the same cleanup operation. The decision may carry
    // the shared (still unwithdrawn) marker after a lost CAS; copying it back
    // into the mirror would re-expose a destructive instruction at the exact
    // interruption boundary the local suppression was meant to cover.
    if let Some(stored) = stored.as_ref()
        && stored.row.revision == journal.revision
    {
        let stored = decode_work(stored)?;
        if let (Some(local), Some(shared)) =
            (stored.record.pending.as_ref(), journal.pending.as_mut())
            && local.operation_id == shared.operation_id
            && local.manual_action.is_none()
        {
            shared.manual_action = None;
        }
    }
    let previous_staging = placeholder
        .as_ref()
        .and_then(|work| work.staging.as_ref())
        .or_else(|| decided.and_then(|work| work.staging.as_ref()));
    let preserve_previous = decided
        .and_then(|work| work.record.pending.as_ref())
        .zip(previous_staging)
        .is_some_and(|(pending, previous)| {
            pending.operation_id.as_uuid() == &previous.operation_id
                && pending.operation_id.as_uuid() != &staging.operation_id
        });
    let mut journal_staging = if preserve_previous {
        // The shared record still names the previous operation until this
        // CAS succeeds. Keep its recovery binding as the row's primary
        // evidence and persist the proposed replacement beside it; replacing
        // the sole staging record here would make the shared operation
        // unrecoverable after a restart.
        let mut previous = previous_staging
            .expect("a preserved operation has staging")
            .clone();
        let mut replacement = staging.clone();
        replacement.pre_cas_placeholder = false;
        replacement.pre_cas_journal = true;
        replacement.pre_cas_replacement = None;
        previous.pre_cas_replacement = Some(Box::new(replacement));
        previous
    } else {
        staging.clone()
    };
    journal_staging.pre_cas_placeholder = decided.is_none() || placeholder.is_some();
    journal_staging.pre_cas_journal = true;
    retire_dropped_snapshot(state, connection, previous_staging, Some(&journal_staging)).await;
    let row = row_for(connection, path, &journal, etag, Some(&journal_staging))?;
    let row = match &stored {
        None => match state.insert_path_agreement(row).await {
            Ok(row) => row,
            Err(StateError::RevisionMismatch { .. }) => return Err(OrdinaryError::Stale),
            Err(error) => return Err(error.into()),
        },
        Some(stored) if decided.is_some() || placeholder.is_some() => {
            match state.update_path_agreement(row, stored.row.revision).await {
                Ok(row) => row,
                Err(StateError::RevisionMismatch { .. }) => return Err(OrdinaryError::Stale),
                Err(error) => return Err(error.into()),
            }
        }
        // A local writer installed a real mirror between the decision and
        // this journal. Never overwrite it with a pre-CAS placeholder.
        Some(_) => return Err(OrdinaryError::Stale),
    };
    decode_work(&row)
}

/// Records one pending transition **before** its effects. An unfinished
/// transition of the same kind that is this device's own observed operation
/// (read from the agreement the caller's decision was made against) keeps its
/// durable operation identity, unless the caller forces a fresh one (`Some`)
/// because the transition's content changed and the old identity no longer
/// describes it. Another device's transition is never inherited.
///
/// `item_id` is the durable catalog identity this path carries (the existing
/// catalog identity, or the deterministic ordinary identity): on a path that
/// never had an agreed state it anchors the pre-transition placeholder so no
/// fresh identity is minted into a shared record.
///
/// The installation binds to **the agreement revision the decision was made
/// against** (`decided`): the write CASes exactly that record (or its proven
/// absence), so a record that moved underneath — a peer installing its own
/// transition in the window — is never overwritten with this decision's old
/// evidence. A lost CAS race re-reads the shared record and revalidates once:
/// the retry runs only when the fresh record still is the decision's revision
/// state (a local mirror collision, the shared record unmoved) or already
/// carries exactly this transition's own operation; anything else is
/// [`OrdinaryError::Stale`] and the caller re-plans.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn record_pending<R: RemoteOps>(
    state: &AccountStore,
    remote: &R,
    connection: ConnectionId,
    binding: &AgreementBinding,
    path: &OrdinaryPath,
    decided: Option<&AgreementWork>,
    item_id: ItemId,
    kind: TransitionKind,
    desired: DesiredState,
    evidence: TransitionEvidence,
    manual_action: Option<String>,
    staging: Option<StagingEvidence>,
    operation_id: Option<OperationId>,
    cancel: &CancellationToken,
) -> Result<AgreementWork, OrdinaryError> {
    let operation_id =
        operation_id.unwrap_or_else(|| transition_operation(decided, kind, &desired));
    // Staging evidence is bound to this transition's durable operation
    // identity: an interrupted run resumes the same identity and the same
    // staged work, never a freshly minted one.
    let staging = staging.map(|mut staging| {
        staging.operation_id = *operation_id.as_uuid();
        staging.pre_cas_placeholder = false;
        staging.pre_cas_journal = false;
        // Only the local pre-CAS journal carries two bindings. Once this CAS
        // installs an operation, its mirrored evidence names that operation
        // alone; the journal itself reconstructs any displaced predecessor.
        staging.pre_cas_replacement = None;
        staging
    });
    let intent = staging.as_ref().and_then(|staging| {
        if !matches!(
            kind,
            TransitionKind::Adopt | TransitionKind::Publish | TransitionKind::Restore
        ) {
            return None;
        }
        let version_id = VersionId::from_uuid(staging.version_id).ok()?;
        let catalog_operation = if kind == TransitionKind::Adopt {
            operation_id
        } else {
            staging
                .catalog_operation
                .and_then(|id| OperationId::from_uuid(id).ok())?
        };
        Some(TransitionIntent {
            item_id,
            version_id,
            catalog_operation,
        })
    });
    let pending = PendingTransition {
        operation_id,
        kind,
        desired: desired.clone(),
        evidence,
        intent,
        manual_action,
    };
    // The agreed state of a brand-new record is the durable "agreed
    // absent" placeholder anchored at this path's catalog identity; every
    // later record keeps the real last-agreed state. The placeholder is
    // only ever read alongside the pending transition that superseded it,
    // and the settled record replaces it with the real state.
    let agreed = decided
        .map(|work| work.record.agreed.clone())
        .unwrap_or_else(|| {
            AgreedState::Deleted(AgreedDeletion {
                item_id,
                revision: operation_id,
            })
        });
    let mut record = next_record(decided, path, binding, agreed, Some(pending))?;
    let mut journaled = None;
    if matches!(
        kind,
        TransitionKind::Adopt | TransitionKind::Publish | TransitionKind::Restore
    ) && let Some(staging) = staging.as_ref()
    {
        journaled = Some(
            match journal_transition(state, connection, path, decided, &record, staging).await {
                Ok(journal) => journal,
                Err(error) => {
                    if matches!(&error, OrdinaryError::Stale) {
                        retire_dropped_snapshot(state, connection, Some(staging), None).await;
                    }
                    return Err(error);
                }
            },
        );
        if decided.is_none() {
            // The local pre-CAS journal occupies revision one. The first
            // shared pending record must advance past it so the successful
            // create can also advance the local mirror. Its remote guard is
            // still Create: the journal has no remote validator.
            record = next_record(
                journaled.as_ref(),
                path,
                binding,
                record.agreed.clone(),
                record.pending.clone(),
            )?;
        }
    }
    let commit_base = match (decided, journaled.as_ref()) {
        (None, Some(journal)) => Some(journal),
        _ => decided,
    };
    let agreement = AgreementContext::new(state, remote, connection, cancel);
    match commit(&agreement, path, commit_base, &record, staging.as_ref()).await {
        Ok(work) => Ok(work),
        // The CAS lost its race. Re-read and revalidate once against the
        // revision the decision used: a record that merely failed to mirror
        // locally still is the decision's state and may be installed; a peer's
        // newer record is never overwritten with this decision's old evidence.
        Err(OrdinaryError::Stale) => {
            let fresh = load(state, remote, connection, binding, path, cancel).await?;
            if let Some(fresh) = &fresh
                && fresh
                    .record
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.operation_id == operation_id)
            {
                // This transition's own installation already landed (an
                // ambiguous answer settled by exact bytes): the record carries
                // it and no second write is replayed.
                return Ok(fresh.clone());
            }
            if !decision_still_applies(decided, fresh.as_ref()) {
                return Err(OrdinaryError::Stale);
            }
            let result = commit(&agreement, path, fresh.as_ref(), &record, staging.as_ref()).await;
            if matches!(&result, Err(OrdinaryError::Stale)) {
                // A local mirror collision can report Stale after the remote
                // write actually landed. Re-read before releasing the source:
                // our own landed operation still owns it; a peer's record does
                // not, and the load has already retired its staging evidence.
                let current = load(state, remote, connection, binding, path, cancel).await?;
                if let Some(current) = &current
                    && current
                        .record
                        .pending
                        .as_ref()
                        .is_some_and(|pending| pending.operation_id == operation_id)
                {
                    return Ok(current.clone());
                }
                let snapshot_owned = staging
                    .as_ref()
                    .and_then(|staging| staging.snapshot_id)
                    .is_some_and(|snapshot_id| {
                        current
                            .as_ref()
                            .and_then(|work| work.staging.as_ref())
                            .is_some_and(|current| current.owns_snapshot(snapshot_id))
                    });
                if !snapshot_owned {
                    retire_dropped_snapshot(state, connection, staging.as_ref(), None).await;
                }
                return Err(OrdinaryError::Stale);
            }
            result
        }
        Err(error) => Err(error),
    }
}

/// True when the freshly read record still is the state one transition's
/// decision was made against: the same record revision, or the same proven
/// absence of a record. Anything else moved underneath the decision and must
/// be re-decided, never overwritten.
fn decision_still_applies(decided: Option<&AgreementWork>, fresh: Option<&AgreementWork>) -> bool {
    // A local placeholder represents the same remote absence as `None`. It
    // must neither make an unchanged absence look stale nor tie a peer's
    // revision-one record and authorize an overwrite.
    let decided = decided.filter(|work| !is_pre_cas_placeholder(work));
    let fresh = fresh.filter(|work| !is_pre_cas_placeholder(work));
    match (decided, fresh) {
        (None, None) => true,
        (Some(decided), Some(fresh)) => decided.record.revision == fresh.record.revision,
        _ => false,
    }
}

/// Settles one path as agreed present content. `validator` is the strong
/// validator the ordinary object was last observed with; `revision` is the
/// catalog operation carrying the same bytes.
///
/// The settle is bound to **the agreement revision proved by the destination
/// verification**: it CASes exactly the record the caller verified against,
/// and a record that moved underneath (a peer installing its own transition
/// between the proving GET and this CAS) is [`OrdinaryError::Stale`] — the
/// caller re-plans and the peer's transition, its recovery evidence, is never
/// erased by a blind settle retry.
///
/// The staged work of the settled transition retires with it: reusable
/// staging is persisted while the transition is pending, and released once
/// the transition settles so occupancy returns to baseline.
pub(crate) async fn settle_present<R: RemoteOps>(
    ctx: &AgreementContext<'_, R>,
    binding: &AgreementBinding,
    path: &OrdinaryPath,
    proved: &AgreementWork,
    content: &AgreedContent,
    staging: Option<&StagingEvidence>,
) -> Result<AgreementWork, OrdinaryError> {
    let staging = staging.map(|staging| StagingEvidence {
        snapshot_id: None,
        object: None,
        pre_cas_placeholder: false,
        pre_cas_journal: false,
        pre_cas_replacement: None,
        ..staging.clone()
    });
    let record = next_record(
        Some(proved),
        path,
        binding,
        AgreedState::Present(content.clone()),
        None,
    )?;
    commit(ctx, path, Some(proved), &record, staging.as_ref()).await
}

/// Settles one path as an agreed deletion. Only ever called after direct
/// observation of the exact key plus the committed catalog agree the path is
/// gone — never from a listing gap.
///
/// Like [`settle_present`] this settles only the agreement revision the
/// verification proved: a racing peer's transition is never erased, and the
/// settled transition's staged work is retired.
pub(crate) async fn settle_deleted<R: RemoteOps>(
    ctx: &AgreementContext<'_, R>,
    binding: &AgreementBinding,
    path: &OrdinaryPath,
    proved: &AgreementWork,
    deletion: &AgreedDeletion,
) -> Result<AgreementWork, OrdinaryError> {
    let record = next_record(
        Some(proved),
        path,
        binding,
        AgreedState::Deleted(deletion.clone()),
        None,
    )?;
    commit(ctx, path, Some(proved), &record, None).await
}

/// Settles one path as an agreed deletion **without any remote write**: the
/// exact record the CAS settlement installs, mirrored locally by read-only
/// connections whose direct observation and committed catalog already agree
/// the path is gone. The mirror row steps one revision past the shared record
/// and stays bound to that record's strong validator, so [`load`] preserves
/// this settlement across every reload while the shared record is unchanged
/// and never restores its old pending record over it; a shared record that
/// moved is never erased. Writable connections keep using [`settle_deleted`].
///
/// Like [`settle_deleted`] this settles only the agreement revision the
/// verification proved (the mirror update is CAS on that revision) and the
/// settled transition's staged work retires with it.
pub(crate) async fn settle_deleted_local(
    state: &AccountStore,
    connection: ConnectionId,
    binding: &AgreementBinding,
    path: &OrdinaryPath,
    proved: &AgreementWork,
    deletion: &AgreedDeletion,
) -> Result<AgreementWork, OrdinaryError> {
    let record = next_record(
        Some(proved),
        path,
        binding,
        AgreedState::Deleted(deletion.clone()),
        None,
    )?;
    let row = row_for(connection, path, &record, proved.etag.clone(), None)?;
    let row = match state
        .update_path_agreement(row, proved.record.revision)
        .await
    {
        Ok(row) => row,
        Err(StateError::RevisionMismatch { .. }) => return Err(OrdinaryError::Stale),
        Err(error) => return Err(error.into()),
    };
    // The staged work retires only after the settlement lands: a lost mirror
    // CAS leaves the transition's durable source intact for the next proof.
    retire_dropped_snapshot(state, connection, proved.staging.as_ref(), None).await;
    decode_work(&row)
}

/// The candidate evidence of one staged ordinary transition.
pub(crate) fn candidate(size: u64, sha256: Sha256Digest, upload_id: UploadId) -> CandidateEvidence {
    CandidateEvidence {
        size,
        sha256,
        upload_id: Some(upload_id),
    }
}

/// The staged object one pending transition may re-emit: only staging bound
/// to **this exact transition** — the same durable operation identity, the
/// same upload, and size and digest matching its recorded candidate. Old
/// local staging (a settled transition's leftovers, or another device's
/// staged work) never re-emits under a newer transition.
pub(crate) fn bound_object(
    pending: &PendingTransition,
    staging: &StagingEvidence,
) -> Option<ObjectRef> {
    let candidate = pending.evidence.candidate.as_ref()?;
    let object = staging.object.clone()?;
    let bound = staging.operation_id == *pending.operation_id.as_uuid()
        && UploadId::from_uuid(staging.upload_id).ok() == candidate.upload_id
        && candidate.size == object.size
        && candidate.sha256 == object.sha256;
    bound.then_some(object)
}

/// The destination evidence of one directly observed ordinary object.
pub(crate) fn destination(object: &OrdinaryObject, sha256: Sha256Digest) -> DestinationEvidence {
    DestinationEvidence {
        size: object.size,
        sha256,
        validator: object.validator.clone(),
    }
}

/// The staging evidence of one freshly minted transition identity.
pub(crate) fn staging(
    operation_id: OperationId,
    upload_id: UploadId,
    version_id: VersionId,
) -> StagingEvidence {
    StagingEvidence {
        operation_id: *operation_id.as_uuid(),
        upload_id: *upload_id.as_uuid(),
        version_id: *version_id.as_uuid(),
        snapshot_id: None,
        object: None,
        validator: None,
        source_validator: None,
        source_size: None,
        source_sha256: None,
        modified: None,
        item_id: None,
        parent_ids: Vec::new(),
        display_time: None,
        display_name: None,
        prior_path: None,
        catalog_operation: None,
        ancestor_move: None,
        pre_cas_placeholder: false,
        pre_cas_journal: false,
        pre_cas_replacement: None,
    }
}

/// The durable staging file name of one ordinary snapshot. The ordinary-
/// specific suffix distinguishes its begin -> bind -> complete registration
/// window from an active local capture's `<snapshot-id>.snap`, allowing only
/// provably ordinary interrupted registrations to be reclaimed after restart.
pub(crate) fn staged_path(staging_dir: &Path, snapshot_id: SnapshotId) -> std::path::PathBuf {
    staging_dir.join(format!("{snapshot_id}.ordinary.snap"))
}
