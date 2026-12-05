//! The publication and application loop.
//!
//! Crash-safe ordering, enforced here:
//!
//! 1. **resume first, mutate never**: a dispatched candidate is resolved by
//!    identity only — the live `HEAD` commit, then a batched committed-
//!    ancestry search for the exact candidate commit. An absent candidate is
//!    **never** re-driven from incomplete evidence (no fabricated publish
//!    sets, no stale ETag writes); it simply re-plans with fresh immutable
//!    identifiers against the current base, which is self-correcting: a
//!    change that already landed converges instead of rewriting;
//! 2. content-complete local intents merge with the committed namespace via
//!    the pure [`hfdrive_core::reconcile`] planner; conflicts persist before
//!    external work, while local actions enter the runnable journal only once
//!    their exact target namespace is committed and before any local effect;
//! 3. one commit batch becomes one candidate whose fresh commit/generation/
//!    version identifiers are persisted as candidate and any outbox evidence
//!    **before** its external dispatch;
//! 4. exactly one conditional `HEAD` write per candidate (never blind
//!    retries); precondition failures park the entries and re-reconcile
//!    against the fresh head with new identifiers;
//! 5. after a committed publication (or for remote-only/read-only rounds)
//!    the journaled local actions execute through the guarded CFAPI
//!    operations, then entries complete — generation guarded, so a
//!    superseded upload never clears newer edits. A combined rename/update
//!    persists the actual post-move USN before its update can run; refused
//!    actions retain the original common base and source registry until
//!    replacement work settles.
//!    A replacement's payload must be bound before another round can plan
//!    destructive local work; capture/admission failures leave its source intact.
//!
//! Remote-only changes flow through the same pipeline with an empty intent
//! set: they become guarded local actions and never upload anything.
//! Read-only connections materialize committed state the same way and never
//! initialize, upload, or mutate remotely.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use hfdrive_core::catalog::{CatalogRoot, CatalogWriter};
use hfdrive_core::format::{
    self, CommitV1, DisplayMetadata, HeadV1, ItemKind, ItemRecord, VersionV1,
};
use hfdrive_core::ids::{
    ActionId, CommitId, ConnectionId, DeviceId, GenerationId, ItemId, OperationId, SnapshotId,
    UploadId, VersionId, WorkspaceId,
};
use hfdrive_core::reconcile::{CatalogView, ReconcileMode, ReconcilePlan};
use hfdrive_core::storage::{ObjectRef, Sha256Digest, StableSnapshot};
use hfdrive_publication::MetadataRecord;
use hfdrive_publication::coordinator::{
    HeadVersion, InitOutcome, PublicationCandidate, PublishResult,
};
use hfdrive_state::{
    BaselineKind, CommitRecord, CommitStatus, LocalAction, LocalActionKind as StateActionKind,
    LocalActionState, OutboxEntry, OutboxState, OutboxTransition, RetryClass, TransferDirection,
    TransferRecord, TransferState,
};
use tokio_util::sync::CancellationToken;

use crate::sync::apply;
use crate::sync::ordinary_agreement::{self, OrdinaryError};
use crate::sync::ordinary_work;
use crate::sync::outbox::{
    CaptureEvidence, IntentKind, PayloadCheckpoints, PendingContent, PhaseStep, SyncIntent,
    display_timestamp, intent_entry, next_step, parse_intent, staged_payload, transfer_id_for,
};
use crate::sync::plan::{
    self, ActionFacts, PlanCache, PlanError, PlanSources, PlannedRound, RemoteViewKey,
    build_local_intents, record_common_bases, registry_digest, registry_item,
};
use crate::sync::remote::{RemoteError, RemoteHead, RemoteIdentity, RemoteOps};

/// Everything one round needs about the connection.
async fn read_valid_head<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
) -> Result<Option<RemoteHead>, RemoteError> {
    let head = ctx.remote.read_head(ctx.cancel).await?;
    if let Some(head) = &head {
        RemoteIdentity {
            workspace: ctx.workspace,
            root_item: ctx.root_item_id,
        }
        .check_head(&head.head)?;
    }
    Ok(head)
}

/// The ordinary pass context of one round, bound to the connection's stable
/// owner/bucket/workspace/root identity.
async fn ordinary_context<'a, R: RemoteOps>(
    ctx: &'a RoundContext<'_, R>,
    writable: bool,
) -> Result<ordinary_work::OrdinaryContext<'a, R>, PublishError> {
    let connection = ctx
        .state
        .get_connection(ctx.connection)
        .await?
        .ok_or(PublishError::UnsupportedFormat)?;
    let binding = ordinary_agreement::binding(
        connection.binding.bucket.owner_id,
        connection.binding.bucket.bucket_id,
        ctx.workspace,
        ctx.root_item_id,
    );
    Ok(ordinary_work::OrdinaryContext {
        state: ctx.state,
        remote: ctx.remote,
        connection: ctx.connection,
        workspace: ctx.workspace,
        root_item: ctx.root_item_id,
        binding,
        staging_dir: ctx.staging_dir,
        scheduler: ctx.scheduler,
        writable,
        cancel: ctx.cancel,
    })
}

/// The items whose final content is a historical restore (or a resolved
/// conflict side reusing historical bytes): their ordinary key publication is
/// a `Restore` transition.
fn restore_items(planning: &[OutboxEntry]) -> std::collections::BTreeSet<ItemId> {
    planning
        .iter()
        .filter_map(|entry| {
            let intent = parse_intent(entry).ok()?;
            matches!(
                intent,
                SyncIntent::Restore { .. } | SyncIntent::Resolve { .. }
            )
            .then(|| intent.item_id())
        })
        .collect()
}

/// Restore, file Resolve and directory conflict-choice commands do not mutate
/// Explorer when enqueued. The publication planner quite correctly treats
/// their requested state as the local intent, so add the separate guarded
/// materialization edge from the actual local base to the final committed
/// state. Deterministic action IDs make a lost-HEAD recovery reuse the original
/// journal rows rather than adding second updates or renames.
fn plan_enqueue_only_updates<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planning: &[OutboxEntry],
    sources: &PlanSources,
    planned: &mut ReconcilePlan,
    recovered: bool,
) -> Result<(), PublishError> {
    // Command intents name a requested winner, not a filesystem effect. Keep
    // every genuine Explorer move when resolving the physical source, even if
    // reconciliation later supersedes that move's remote operation.
    let command_operations: HashSet<OperationId> = planning
        .iter()
        .filter(|entry| crate::sync::outbox::is_directory_conflict_resolution(entry))
        .map(|entry| entry.operation_id)
        .collect();
    let physical_locations = source_locations(sources, &command_operations);
    for entry in planning {
        let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
        if crate::sync::outbox::is_directory_conflict_resolution(entry) {
            let SyncIntent::Move {
                item_id,
                parent_id,
                name,
            } = &intent
            else {
                return Err(PublishError::UnsupportedFormat);
            };
            let item = ItemId::from_uuid(*item_id).map_err(|_| PublishError::UnsupportedFormat)?;
            let parent =
                ItemId::from_uuid(*parent_id).map_err(|_| PublishError::UnsupportedFormat)?;
            let record = planned
                .remote_ops
                .iter()
                .rev()
                .map(|operation| &operation.record)
                .find(|record| {
                    record.item_id == item
                        && !record.deleted
                        && record.kind == ItemKind::Directory
                        && record.parent_id == Some(parent)
                        && record.name == *name
                });
            let target = match record {
                Some(record) => hfdrive_core::reconcile::ItemState::from_record(record, None, None)
                    .map_err(PlanError::from)?,
                None => {
                    let Some(target) = sources.remote.get(item).filter(|target| {
                        !target.deleted
                            && target.kind == ItemKind::Directory
                            && target.parent_id == Some(parent)
                            && target.name == *name
                    }) else {
                        continue;
                    };
                    target.clone()
                }
            };
            let mut expected = sources.base.get(item).cloned().ok_or_else(|| {
                PublishError::Plan(PlanError::MissingContext(format!(
                    "the actual local base for directory resolution {item} is missing"
                )))
            })?;
            if let Some((parent, name)) = physical_locations.get(&item) {
                expected.parent_id = *parent;
                expected.name = name.clone();
            }
            if expected.location_equal(&target) {
                continue;
            }
            planned.local_actions.retain(|action| {
                action.item_id != item
                    || action.action != hfdrive_core::reconcile::LocalActionKind::Rename
            });
            let action_id = ActionId::from_uuid(uuid::Uuid::new_v5(
                ctx.workspace.as_uuid(),
                &[
                    entry.operation_id.as_bytes().as_slice(),
                    b":directory-resolution-apply",
                ]
                .concat(),
            ))
            .map_err(|_| PublishError::UnsupportedFormat)?;
            planned
                .local_actions
                .push(hfdrive_core::reconcile::LocalAction {
                    action_id,
                    item_id: item,
                    action: hfdrive_core::reconcile::LocalActionKind::Rename,
                    expected: Some(expected),
                    target: Some(target),
                    local_alias: None,
                });
            continue;
        }
        let (item, object, requested_location) = match &intent {
            SyncIntent::Restore {
                item_id, object, ..
            } => (
                ItemId::from_uuid(*item_id).map_err(|_| PublishError::UnsupportedFormat)?,
                object,
                None,
            ),
            SyncIntent::Resolve {
                item_id,
                parent_id,
                name,
                object,
                ..
            } => (
                ItemId::from_uuid(*item_id).map_err(|_| PublishError::UnsupportedFormat)?,
                object,
                Some((
                    Some(
                        ItemId::from_uuid(*parent_id)
                            .map_err(|_| PublishError::UnsupportedFormat)?,
                    ),
                    name.as_str(),
                )),
            ),
            _ => continue,
        };
        let final_record = planned
            .remote_ops
            .iter()
            .rev()
            .map(|operation| &operation.record)
            .find(|record| record.item_id == item);
        let target = if let Some(record) = final_record {
            // Coalescing can reuse the peer's version when its bytes equal the
            // selected ones. The last planned record for this item is the
            // merged command result; looking only for the command's proposed
            // version misses exactly that final rename + content transition.
            if record.deleted
                || record.kind != ItemKind::File
                || (!recovered
                    && !requested_location.as_ref().is_none_or(|(parent, name)| {
                        record.parent_id == *parent && record.name == *name
                    }))
            {
                continue;
            }
            let Some(committed_version) = record.content_version_id else {
                continue;
            };
            let planned_binding = planned
                .versions
                .iter()
                .find(|planned| planned.version_id == committed_version);
            let committed_binding = sources
                .remote
                .get(item)
                .filter(|committed| committed.content_version_id == Some(committed_version));
            let (sha256, size) = match (planned_binding, committed_binding) {
                (Some(binding), _) => (Some(binding.object.sha256), Some(binding.object.size)),
                (None, Some(binding)) => (binding.content_sha256, binding.content_size),
                (None, None) => {
                    return Err(PublishError::Plan(PlanError::MissingContext(format!(
                        "the enqueue-only version binding for item {item} is missing"
                    ))));
                }
            };
            if !recovered && (sha256 != Some(object.sha256) || size != Some(object.size)) {
                continue;
            }
            hfdrive_core::reconcile::ItemState::from_record(record, sha256, size)
                .map_err(PlanError::from)?
        } else {
            // The command may converge with a peer's already-committed bytes.
            // In that case there is deliberately no remote operation and no
            // newly allocated version record: the selected peer version is
            // the final identity Explorer must materialize.
            let Some(target) = sources.remote.get(item).filter(|target| {
                !target.deleted
                    && target.kind == ItemKind::File
                    && (recovered
                        || (target.content_sha256 == Some(object.sha256)
                            && target.content_size == Some(object.size)
                            && requested_location.as_ref().is_none_or(|(parent, name)| {
                                target.parent_id == *parent && target.name == *name
                            })))
            }) else {
                continue;
            };
            target.clone()
        };
        let mut expected = sources.base.get(item).cloned().ok_or_else(|| {
            PublishError::Plan(PlanError::MissingContext(format!(
                "the actual local base for enqueue-only item {item} is missing"
            )))
        })?;
        if recovered && let Some((parent, name)) = physical_locations.get(&item) {
            expected.parent_id = *parent;
            expected.name = name.clone();
        }
        let relocate = !expected.location_equal(&target);
        let update = expected.content_version_id != target.content_version_id
            || !expected.content_equal(&target);
        // A recovered candidate can make core emit a planning-only rename (or
        // random rename/update pair) for the same remote delta. Replace those
        // with the command's deterministic, fully materializing transition.
        planned.local_actions.retain(|action| {
            action.item_id != item
                || !matches!(
                    action.action,
                    hfdrive_core::reconcile::LocalActionKind::Rename
                        | hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder
                )
        });
        if !relocate && !update {
            continue;
        }
        let rename_action_id = if relocate {
            let action_id = ActionId::from_uuid(uuid::Uuid::new_v5(
                ctx.workspace.as_uuid(),
                &[
                    entry.operation_id.as_bytes().as_slice(),
                    b":enqueue-only-rename",
                ]
                .concat(),
            ))
            .map_err(|_| PublishError::UnsupportedFormat)?;
            planned
                .local_actions
                .push(hfdrive_core::reconcile::LocalAction {
                    action_id,
                    item_id: item,
                    action: hfdrive_core::reconcile::LocalActionKind::Rename,
                    expected: Some(expected.clone()),
                    target: Some(target.clone()),
                    local_alias: None,
                });
            Some(action_id)
        } else {
            None
        };
        if update {
            let action_id = match rename_action_id {
                Some(rename) => plan::post_rename_update_id(rename)?,
                None => {
                    // A converged command can finish V1 and then discover an
                    // equal-byte V3 before its bookkeeping closes. The V1
                    // receipt is immutable history, not the V3 transition;
                    // key the new guarded update by its selected version
                    // instead of rejecting the completed row forever.
                    let selected = target
                        .content_version_id
                        .ok_or(PublishError::UnsupportedFormat)?;
                    ActionId::from_uuid(uuid::Uuid::new_v5(
                        ctx.workspace.as_uuid(),
                        &[
                            entry.operation_id.as_bytes().as_slice(),
                            b":enqueue-only-apply",
                            selected.as_bytes().as_slice(),
                        ]
                        .concat(),
                    ))
                    .map_err(|_| PublishError::UnsupportedFormat)?
                }
            };
            let mut update_expected = expected;
            if relocate {
                update_expected.parent_id = target.parent_id;
                update_expected.name = target.name.clone();
                update_expected.item_revision = target.item_revision;
                update_expected.location_operation = target.location_operation;
            }
            planned
                .local_actions
                .push(hfdrive_core::reconcile::LocalAction {
                    action_id,
                    item_id: item,
                    action: hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder,
                    expected: Some(update_expected),
                    target: Some(target),
                    local_alias: None,
                });
        }
    }
    Ok(())
}

/// The still-staged capture of each planned content upload, keyed by the
/// payload identity its ordinary write publishes. A capture that is gone or
/// not uploadable is never treated as a write source.
async fn captured_snapshots<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planning: &[OutboxEntry],
) -> Result<std::collections::BTreeMap<UploadId, StableSnapshot>, PublishError> {
    let mut captured = std::collections::BTreeMap::new();
    for entry in planning {
        let Some(snapshot_id) = entry.snapshot_id else {
            continue;
        };
        let Ok(Some(row)) = ctx.state.snapshot(ctx.connection, snapshot_id).await else {
            continue;
        };
        if let Ok(staged) = staged_payload(entry, &row) {
            captured.insert(staged.upload_id, staged.stable_snapshot());
        }
    }
    Ok(captured)
}

pub struct RoundContext<'a, R: RemoteOps> {
    pub state: &'a hfdrive_state::AccountStore,
    pub remote: &'a R,
    pub connection: ConnectionId,
    pub workspace: WorkspaceId,
    pub root_item_id: ItemId,
    pub device_id: DeviceId,
    pub mode: ReconcileMode,
    pub root: &'a std::path::Path,
    pub staging_dir: &'a std::path::Path,
    pub recovery_dir: &'a std::path::Path,
    pub scheduler: &'a crate::scheduler::Scheduler,
    pub echo: &'a tokio::sync::Mutex<crate::sync::observe::EchoTable>,
    pub plan_cache: &'a PlanCache,
    pub cancel: &'a CancellationToken,
}

impl<R: RemoteOps> RoundContext<'_, R> {
    /// Records one classified failure against an outbox operation (after any
    /// retry transition that cleared stale errors). Safe codes/details only.
    pub(crate) async fn record_outbox_error(
        &self,
        operation: OperationId,
        code: &'static str,
        detail: &str,
    ) {
        crate::sync::work_errors::record_outbox_error(
            self.state,
            self.connection,
            operation,
            code,
            detail,
        )
        .await;
    }

    /// Records one classified failure against a transfer journal row.
    pub(crate) async fn record_transfer_failure(
        &self,
        transfer: hfdrive_core::ids::TransferId,
        error: &PublishError,
    ) {
        crate::sync::work_errors::record_transfer_failure(
            self.state,
            self.connection,
            transfer,
            error,
        )
        .await;
    }

    /// Records one publication-loop failure against an outbox operation.
    /// Cancellation is never recorded as a permanent failure.
    pub(crate) async fn record_outbox_failure(&self, operation: OperationId, error: &PublishError) {
        crate::sync::work_errors::record_outbox_failure(
            self.state,
            self.connection,
            operation,
            error,
        )
        .await;
    }
}

/// What one round achieved.
#[derive(Debug, Default)]
pub struct RoundOutcome {
    pub committed: Vec<CommitId>,
    pub published_operations: Vec<OperationId>,
    pub converged_operations: Vec<OperationId>,
    pub conflicted_operations: Vec<OperationId>,
    pub deferred_operations: Vec<OperationId>,
    pub applied_local_actions: usize,
    pub needs_initialize: bool,
    /// Ordinary changes neither absorbed nor settled: they stay pending and
    /// are never claimed current.
    pub ordinary_drift: u32,
    /// Exact-path ordinary issues (representability/namespace conflicts and
    /// guarded writes that could not land). They stay visible until resolved
    /// and never project up to date.
    pub ordinary_issues: Vec<String>,
    /// The ordinary inventory walk did not cover the whole tree; absence in
    /// it never deletes anything and a follow-up round must re-walk it.
    pub ordinary_incomplete: bool,
    /// The round completed its managed HEAD read, including a verified absent
    /// HEAD on a connection with no established baseline. Early recovery
    /// exits leave this false so they cannot acknowledge an invalidation they
    /// never observed.
    pub head_observed: bool,
    /// The round actually reached its ordinary HEAD/inventory observation.
    /// Early exits (for example, an unbound writable replacement) leave this
    /// false so a skipped round cannot clear a standing incomplete-inventory
    /// warning.
    pub ordinary_inventory_observed: bool,
}

/// Failure of one round. Transient classes park work instead of dropping it.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("planning failed: {0}")]
    Plan(#[from] PlanError),
    #[error("remote work failed: {0}")]
    Remote(#[from] RemoteError),
    #[error("durable state failed: {0}")]
    State(#[from] hfdrive_state::StateError),
    /// A classified capture failure. `code` is a stable
    /// [`crate::sync::work_errors::codes`] class; `detail` is safe text.
    #[error("capture failed: {detail}")]
    Capture { code: &'static str, detail: String },
    #[error("ordinary sync work failed: {0}")]
    Ordinary(#[from] OrdinaryError),
    #[error("local apply failed: {0}")]
    LocalApply(&'static str),
    #[error("the managed remote format is unsupported")]
    UnsupportedFormat,
    #[error("the round was cancelled")]
    Cancelled,
}

/// The candidate bundle persisted as `candidate_head_json` evidence: the
/// exact head, commit and version records whose identifiers were generated
/// before any external work. It is identity evidence for crash resolution —
/// it is **never** re-driven as a write.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateBundle {
    pub head: serde_json::Value,
    pub commit: serde_json::Value,
    pub versions: Vec<serde_json::Value>,
}

impl CandidateBundle {
    pub fn head_v1(&self) -> Result<HeadV1, PublishError> {
        serde_json::from_value(self.head.clone()).map_err(|_| PublishError::UnsupportedFormat)
    }
    pub fn commit_v1(&self) -> Result<CommitV1, PublishError> {
        serde_json::from_value(self.commit.clone()).map_err(|_| PublishError::UnsupportedFormat)
    }
    pub fn versions_v1(&self) -> Result<Vec<VersionV1>, PublishError> {
        self.versions
            .iter()
            .map(|value| {
                serde_json::from_value(value.clone()).map_err(|_| PublishError::UnsupportedFormat)
            })
            .collect()
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, PublishError> {
    serde_json::to_value(value).map_err(|error| {
        PublishError::Plan(PlanError::Rejected(format!(
            "{}: {error}",
            std::any::type_name::<T>()
        )))
    })
}

// ---------------------------------------------------------------------------
// The round
// ---------------------------------------------------------------------------

/// Runs one full round for the connection's pending durable work.
///
/// Failures are recorded at their owned sites (capture/upload in
/// [`upload_entry`], the conditional publication in step 8, local application
/// in [`execute_pending_actions`]). A round-level abort (head read, catalog/
/// plan, resume) has no single owning work row, so it is recorded against
/// exactly the entries this round was driving — the tracked `driven` set —
/// and only when that entry is still unfinished, not excluded, and carries no
/// newer owned-site record. Parked-for-retry and published work are never
/// stamped. Normal cancellation (shutdown/pause) records nothing anywhere.
pub async fn run_round<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    writable: bool,
) -> Result<RoundOutcome, PublishError> {
    let mut driven: Vec<OperationId> = Vec::new();
    let result = run_round_inner(ctx, writable, &mut driven).await;
    if let Err(error) = &result {
        if !crate::sync::work_errors::publish_is_cancellation(error) {
            for operation in driven {
                // An owned site already recorded the newer failure for this
                // work (after its own retry/state transitions).
                if ctx
                    .state
                    .work_error(
                        ctx.connection,
                        hfdrive_state::WorkErrorKind::Outbox,
                        *operation.as_uuid(),
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some()
                {
                    continue;
                }
                let Some(entry) = ctx
                    .state
                    .outbox_entry(ctx.connection, operation)
                    .await
                    .ok()
                    .flatten()
                else {
                    continue;
                };
                // Never stamp work that reached a published state before the
                // abort (its local apply is separate work) or an excluded
                // subtree (not this round's work).
                if matches!(
                    entry.state,
                    OutboxState::Published | OutboxState::LocalApplyPending | OutboxState::Complete
                ) {
                    continue;
                }
                let excluded = match parse_intent(&entry) {
                    Ok(intent) => {
                        crate::sync::observe::excluded_here(
                            ctx.state,
                            ctx.connection,
                            intent.item_id(),
                        )
                        .await
                    }
                    Err(_) => true,
                };
                if excluded {
                    continue;
                }
                ctx.record_outbox_failure(operation, error).await;
            }
        }
    }
    result
}

/// Rebinds a durable capture whose operation journal was saved just before
/// the outbox's SnapshotReady edge. A Capturing row with evidence and an exact
/// registration is hashed from its already-flushed file and advanced to Ready;
/// no second snapshot or live-source read is allocated. Upload dispatch calls
/// this before classifying or recapturing anything, so changed live bytes
/// cannot replace the capture already owned by the operation.
pub(crate) async fn recover_ready_captures<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entries: &mut [OutboxEntry],
) -> Result<(), PublishError> {
    let needs_capture = entries.iter().any(|entry| {
        entry.state == OutboxState::Observed
            && entry.snapshot_id.is_none()
            && entry.object_ref.is_none()
            && parse_intent(entry).is_ok_and(|intent| intent.has_content())
    });
    let snapshots = if needs_capture {
        ctx.state.list_snapshots(ctx.connection).await?
    } else {
        Vec::new()
    };
    for entry in entries {
        if entry.state != OutboxState::Observed
            || entry.snapshot_id.is_some()
            || entry.object_ref.is_some()
            || !parse_intent(entry).is_ok_and(|intent| intent.has_content())
        {
            continue;
        }
        match recover_ready_capture(ctx, entry, &snapshots).await {
            Ok(Some(recovered)) => *entry = recovered,
            Ok(None) => {}
            Err(error) => {
                // A damaged or unreadable registration blocks only its own
                // operation. Other ready uploads still dispatch, and the
                // evidence-bearing row remains untouched for the next retry.
                ctx.record_outbox_failure(entry.operation_id, &error).await;
            }
        }
    }
    Ok(())
}

async fn recover_ready_capture<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
    snapshots: &[hfdrive_state::SnapshotRecord],
) -> Result<Option<OutboxEntry>, PublishError> {
    let (journal, bound_snapshot, captured_sha256, _) =
        load_journal_with_capture(ctx.state, ctx.connection, entry.operation_id).await?;
    let mut owned = snapshots
        .iter()
        .filter(|snapshot| snapshot.operation_id == Some(entry.operation_id));
    let snapshot = if let Some(snapshot_id) = bound_snapshot {
        // The exact registration always wins, even after earlier failed
        // attempts left other Capturing rows for this operation.
        owned
            .find(|snapshot| snapshot.snapshot_id == snapshot_id)
            .ok_or_else(|| PublishError::Capture {
                code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
                detail: "the journaled capture registration is missing".to_owned(),
            })?
    } else {
        let mut ready = None;
        let mut capturing = Vec::new();
        for snapshot in owned {
            if snapshot.status == hfdrive_state::SnapshotStatus::Ready
                && snapshot.size.is_some()
                && snapshot.sha256.is_some()
            {
                ready = Some(snapshot);
            } else if snapshot.status == hfdrive_state::SnapshotStatus::Capturing {
                capturing.push(snapshot);
            }
        }
        if let Some(ready) = ready {
            ready
        } else if capturing.len() == 1 {
            capturing[0]
        } else if journal.capture.is_some() {
            return Err(PublishError::UnsupportedFormat);
        } else {
            // Multiple pre-evidence failures are ambiguous but harmless.
            // Upload chooses one empty registration to reuse; none is
            // promoted as a flushed capture here.
            return Ok(None);
        }
    };
    if snapshot.status == hfdrive_state::SnapshotStatus::Capturing {
        let Some(evidence) = journal.capture.as_ref() else {
            if bound_snapshot.is_some() {
                return Err(PublishError::Capture {
                    code: crate::sync::work_errors::codes::CAPTURE_EVIDENCE_MISSING,
                    detail: "the flushed capture has no source evidence".to_owned(),
                });
            }
            return Ok(None);
        };
        let path = snapshot.path.clone();
        let (_, digest, size) = tokio::task::spawn_blocking(move || {
            hfdrive_windows::filesystem::snapshot::read_hashed_coherent(&path)
        })
        .await
        .map_err(|_| PublishError::Capture {
            code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
            detail: "the flushed capture could not be verified".to_owned(),
        })?
        .map_err(|_| PublishError::Capture {
            code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
            detail: "the flushed capture could not be read".to_owned(),
        })?;
        let Some(captured_sha256) = captured_sha256 else {
            return Err(PublishError::Capture {
                code: crate::sync::work_errors::codes::CAPTURE_EVIDENCE_MISSING,
                detail: "the flushed capture has no original digest evidence".to_owned(),
            });
        };
        if size != evidence.size || digest != *captured_sha256.as_bytes() {
            return Err(PublishError::Capture {
                code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
                detail: "the flushed capture bytes do not match their evidence".to_owned(),
            });
        }
        ctx.state
            .complete_snapshot(ctx.connection, snapshot.snapshot_id, size, captured_sha256)
            .await?;
    }
    if snapshot.status != hfdrive_state::SnapshotStatus::Ready
        && snapshot.status != hfdrive_state::SnapshotStatus::Capturing
    {
        return Ok(None);
    }
    Ok(Some(
        ctx.state
            .transition_outbox(
                ctx.connection,
                entry.operation_id,
                OutboxTransition::SnapshotReady {
                    snapshot_id: snapshot.snapshot_id,
                },
            )
            .await?,
    ))
}

async fn run_round_inner<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    writable: bool,
    driven: &mut Vec<OperationId>,
) -> Result<RoundOutcome, PublishError> {
    let mut outcome = RoundOutcome::default();
    // Reconstruct every replacement lost between retiring its action and
    // recording its outbox row before planning anything against fresh guards.
    // A later verified local deletion is considered before the writable gate:
    // it retires the replacement instead of letting that replacement block the
    // deletion and unrelated ready work forever.
    let requeued_actions = ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Requeued))
        .await?;
    for action in &requeued_actions {
        let operation = OperationId::from_uuid(*action.action_id.as_uuid())
            .map_err(|_| PublishError::UnsupportedFormat)?;
        if ctx
            .state
            .outbox_entry(ctx.connection, operation)
            .await?
            .is_none()
        {
            record_requeued_intent(ctx, action).await?;
        }
    }
    let round_started_ms = now_ms();
    // Active work only: completed rows are durable history and are never
    // scanned, deserialized or sorted by a round. Candidate recovery reloads
    // its own completed members explicitly by identity below.
    let baseline = ctx.state.baseline(ctx.connection).await?;
    let mut ancestry_verdicts = AncestryVerdicts::new();
    let mut all = ctx
        .state
        .list_active_outbox(ctx.connection, u32::MAX)
        .await?;
    // Recover the capture before a later deletion can classify that captured
    // generation as uncaptured and close it. Upload still requires the capture
    // journal; a missing journal blocks explicitly.
    recover_ready_captures(ctx, &mut all).await?;
    let superseded_before_capture = plan::superseded_uncaptured(&all);
    let mut replacements_pending = false;
    let mut unresolved_replacements = HashSet::new();
    let mut unresolved_paths = HashSet::new();
    let mut uncaptured_edits: HashMap<ItemId, OutboxEntry> = HashMap::new();
    for action in &requeued_actions {
        let operation = OperationId::from_uuid(*action.action_id.as_uuid())
            .map_err(|_| PublishError::UnsupportedFormat)?;
        let Some(entry) = ctx.state.outbox_entry(ctx.connection, operation).await? else {
            continue;
        };
        let intent = parse_intent(&entry).map_err(|_| PublishError::UnsupportedFormat)?;
        if entry.object_ref.is_none()
            && intent.has_content()
            && !superseded_before_capture.contains(&entry.operation_id)
        {
            replacements_pending = true;
            unresolved_replacements.insert(intent.item_id());
            if let Some(item) = action.item_id {
                unresolved_replacements.insert(item);
            }
            for path in [&action.source_path, &action.target_path]
                .into_iter()
                .flatten()
            {
                unresolved_paths.insert(path.clone());
            }
        }
    }
    if replacements_pending && writable {
        return Ok(outcome);
    }

    // 1. Crash-safe resume: dispatched candidates are resolved by identity
    //    and never re-driven; absent candidates re-plan with fresh IDs.
    let mut planning: Vec<OutboxEntry> = Vec::new();
    let mut resumed = Vec::new();
    let mut parked = Vec::new();
    for entry in all {
        if entry.object_ref.is_none() && !superseded_before_capture.contains(&entry.operation_id) {
            let intent = parse_intent(&entry).map_err(|_| PublishError::UnsupportedFormat)?;
            if intent.has_content() {
                unresolved_replacements.insert(intent.item_id());
                if entry.snapshot_id.is_none()
                    && uncaptured_edits
                        .get(&intent.item_id())
                        .is_none_or(|current| {
                            current.observed_generation <= entry.observed_generation
                        })
                {
                    uncaptured_edits.insert(intent.item_id(), entry.clone());
                }
            }
        }
        match entry.state {
            OutboxState::Complete => {}
            OutboxState::Published | OutboxState::LocalApplyPending => {
                if candidate_recovery_pending(ctx, &baseline, &entry, &mut ancestry_verdicts)
                    .await?
                {
                    driven.push(entry.operation_id);
                    resumed.push(entry);
                }
            }
            OutboxState::MetadataReady => {
                driven.push(entry.operation_id);
                resumed.push(entry);
            }
            OutboxState::PublishUnknown => {
                driven.push(entry.operation_id);
                parked.push(entry);
            }
            _ => {
                if next_step(&entry, round_started_ms) != PhaseStep::Wait {
                    driven.push(entry.operation_id);
                    planning.push(entry);
                }
            }
        }
    }
    let mut recovered_candidate_items = HashMap::new();
    let mut recovered_marks = std::collections::BTreeMap::new();
    let mut recovered_commands = Vec::new();
    // MetadataReady and PublishUnknown rows of one candidate are one recovery
    // unit. Splitting them can prove an earlier create capture against a final
    // catalog that already carries a later edit from the parked half.
    let mut dispatched = resumed;
    let mut ungrouped = Vec::new();
    for entry in parked {
        if entry.candidate_commit.is_some() {
            dispatched.push(entry);
        } else {
            ungrouped.push(entry);
        }
    }
    for group in group_by_candidate(&dispatched) {
        resume_group(
            ctx,
            &group,
            &mut planning,
            &mut outcome,
            &mut recovered_candidate_items,
            &mut recovered_marks,
            &mut recovered_commands,
        )
        .await?;
    }
    for entry in ungrouped {
        resolve_parked_group(
            ctx,
            std::slice::from_ref(&entry),
            &mut planning,
            &mut outcome,
            &mut recovered_candidate_items,
            &mut recovered_marks,
            &mut recovered_commands,
        )
        .await?;
    }
    let pending_moves: HashSet<ItemId> = planning
        .iter()
        .filter_map(|entry| {
            parse_intent(entry).ok().and_then(|intent| match intent {
                SyncIntent::Move { .. } | SyncIntent::MoveAndContent { .. } => {
                    Some(intent.item_id())
                }
                _ => None,
            })
        })
        .collect();
    let mut recovery_deferred: HashSet<ItemId> = if recovered_marks
        .values()
        .any(|mark| mark.deferred_conversion)
    {
        // Finish the recovered rename + identity conversion against the old
        // candidate before minting another candidate. Other ready intents stay
        // durable with their observed locations. Their items must also stay
        // out of this remote-only apply: a pending x->y move must not turn a
        // peer edit at missing x into a deletion or seal x as the local base.
        let deferred = planning
            .iter()
            .filter_map(|entry| parse_intent(entry).ok().map(|intent| intent.item_id()))
            .collect();
        planning.clear();
        deferred
    } else {
        HashSet::new()
    };
    let mut eligible = Vec::with_capacity(planning.len());
    for entry in planning {
        let excluded = match parse_intent(&entry) {
            Ok(intent) => {
                crate::sync::observe::excluded_here(ctx.state, ctx.connection, intent.item_id())
                    .await
            }
            Err(_) => true,
        };
        if !excluded {
            eligible.push(entry);
        }
    }
    planning = eligible;

    // 2. Remote head. Read-only connections never initialize; a writable
    //    connection without a head needs an explicit initialization intent.
    let mut baseline = baseline;
    let observed_head = read_valid_head(ctx).await?;
    outcome.head_observed = true;
    let head = match observed_head {
        Some(head) => head,
        None if baseline.applied_commit.is_some()
            || baseline.observed_commit.is_some()
            || baseline.published_commit.is_some() =>
        {
            return Err(RemoteError::RemoteContentUnavailable.into());
        }
        None => {
            outcome.needs_initialize = writable;
            return Ok(outcome);
        }
    };
    // An ordinary-only candidate has no outbox row to resume. Its durable
    // Candidate record and dispatched-candidate baseline cursor are resolved
    // against the live HEAD or committed ancestry before any re-planning.
    resolve_dispatched_candidate(ctx, &mut baseline, &head, &mut outcome).await?;
    let remote_moved = baseline.applied_commit != Some(head.head.commit_id);
    let mut missing_materializations =
        plan::missing_materializations(ctx.state, ctx.connection, ctx.root).await?;

    ctx.state
        .set_baseline(
            ctx.connection,
            BaselineKind::Observed,
            Some(head.head.commit_id),
        )
        .await?;
    // 3. Complete views and the pure merge. Read-only rounds reconcile in
    //    read-only mode: zero remote ops, local intents deferred, remote
    //    changes materialized through guarded local actions.
    let catalog_root = catalog_root_of(ctx, &head).await?;
    let remote_key = RemoteViewKey {
        connection: ctx.connection,
        workspace: ctx.workspace,
        commit: head.head.commit_id,
        catalog_root,
    };
    let (base, remote) = ctx
        .plan_cache
        .load(
            ctx.state,
            ctx.remote,
            remote_key,
            baseline.applied_commit,
            ctx.cancel,
        )
        .await?;
    // The ordinary Hub tree is a peer of the committed catalog: one complete
    // paginated inventory plus direct observations, overlaid on the committed
    // namespace before the planner runs. Read-only rounds observe only (zero
    // mutations) and leave unabsorbed drift pending.
    let recovery_only = recovered_marks_need_finish(&recovered_marks, &remote);
    if recovery_only && !planning.is_empty() {
        // A non-relocated capture normally finishes during candidate settlement.
        // If the live descendant changed its selected version or deleted it,
        // however, that receipt must settle before any newer local candidate.
        recovery_deferred.extend(
            planning
                .iter()
                .filter_map(|entry| parse_intent(entry).ok().map(|intent| intent.item_id())),
        );
        planning.clear();
    }
    let mut ordinary =
        ordinary_work::collect_ordinary(&ordinary_context(ctx, writable).await?, &remote).await?;
    if recovery_only {
        // Recovered placeholder conversion is part of settling the old
        // candidate. Finish it before unrelated ordinary Hub observations can
        // mint a descendant candidate and strand the old hydration identity.
        ordinary.ops.clear();
    }
    outcome.ordinary_inventory_observed = true;
    outcome.ordinary_drift = u32::try_from(ordinary.drift).unwrap_or(u32::MAX);
    outcome.ordinary_incomplete = !ordinary.complete_inventory;
    outcome.ordinary_issues.extend(
        ordinary
            .conflicts
            .iter()
            .map(|conflict| conflict.to_string()),
    );
    // A preserved claim restates a committed content binding at a path with
    // no local object and no pending rename cleanup or freshly adopted
    // recreation. Cleanup-only old keys never enter this set: they await
    // manual Hub removal and must not move their item IDs back. Freshly
    // recreated names arrive through ordinary import with distinct identity.
    let preserved = if recovery_only {
        std::collections::HashSet::new()
    } else {
        preserved_claims(ctx, &remote, &mut ordinary, writable).await?
    };
    let plan_remote = if ordinary.ops.is_empty() {
        remote.clone()
    } else {
        Arc::new(ordinary_work::overlay_view(&remote, &ordinary)?)
    };
    ordinary.ops.retain(|op| {
        remote
            .get(op.record.item_id)
            .is_none_or(|state| state.to_record() != op.record)
    });
    missing_materializations.extend(preserved);
    // Recover against the full sealed base, before missing old locations are
    // removed for materialization. A recovered local move needs that previous
    // content at its new location; the recovered item itself is not a missing
    // placeholder merely because its old registry path no longer exists.
    let base = plan::recovered_candidate_base(base, &recovered_candidate_items)?;
    if !recovered_candidate_items.is_empty() {
        defer_pending_move_subtrees(&base, &remote, &pending_moves, &mut recovery_deferred);
    }
    missing_materializations.retain(|item| {
        !recovered_candidate_items.contains_key(item) && !recovery_deferred.contains(item)
    });
    let base = plan::materialization_base(base, missing_materializations)?;
    let intents = build_local_intents(&planning, &base, &plan_remote);
    let sources = PlanSources {
        base,
        remote: plan_remote,
        intents,
    };

    let mut planned =
        plan::plan_round(ctx.state, ctx.connection, ctx.workspace, ctx.mode, &sources).await?;
    stabilize_recovered_action_ids(ctx, &mut planned.plan, &remote, &recovered_marks)?;
    planned.outcomes.extend(
        superseded_before_capture
            .iter()
            .copied()
            .map(|operation| (operation, plan::IntentOutcomeKind::Superseded)),
    );
    // An uncaptured edit is not a core content intent (there is no payload to
    // bind yet), so the pure planner sees the sealed base and can mistake a
    // peer deletion for a clean local removal. Preserve the actual edited
    // bytes, but hold the destructive deletion until capture has secured a
    // replacement. A later verified local deletion excludes the edit above.
    let dirty_deletions: BTreeSet<ItemId> = planned
        .plan
        .local_actions
        .iter()
        .filter(|action| {
            writable
                && action.action == hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder
                && uncaptured_edits.contains_key(&action.item_id)
        })
        .map(|action| action.item_id)
        .collect();
    for item in dirty_deletions {
        if crate::sync::observe::excluded_here(ctx.state, ctx.connection, item).await {
            continue;
        }
        let Some(entry) = uncaptured_edits.get(&item) else {
            continue;
        };
        let action_id = ActionId::from_uuid(uuid::Uuid::new_v5(
            ctx.workspace.as_uuid(),
            &[
                entry.operation_id.as_bytes().as_slice(),
                b":preserve-uncaptured",
            ]
            .concat(),
        ))
        .map_err(|_| PublishError::UnsupportedFormat)?;
        if ctx
            .state
            .local_action(ctx.connection, action_id)
            .await?
            .is_some()
        {
            continue;
        }
        let expected = sources.base.get(item).cloned().ok_or_else(|| {
            PublishError::Plan(PlanError::MissingContext(format!(
                "the uncaptured local base for item {item} is missing"
            )))
        })?;
        planned
            .plan
            .local_actions
            .push(hfdrive_core::reconcile::LocalAction {
                action_id,
                item_id: item,
                action: hfdrive_core::reconcile::LocalActionKind::PreserveDirty,
                expected: Some(expected.clone()),
                target: Some(expected),
                local_alias: None,
            });
    }
    let mut included_actions = Vec::with_capacity(planned.plan.local_actions.len());
    for action in planned.plan.local_actions.drain(..) {
        let excluded =
            crate::sync::observe::excluded_here(ctx.state, ctx.connection, action.item_id).await;
        let uncaptured_preservation = action.action
            == hfdrive_core::reconcile::LocalActionKind::PreserveDirty
            && uncaptured_edits.contains_key(&action.item_id);
        if !excluded
            && (!unresolved_replacements.contains(&action.item_id) || uncaptured_preservation)
        {
            included_actions.push(action);
        }
    }
    planned.plan.local_actions = included_actions;
    planned
        .retain_base
        .extend(unresolved_replacements.iter().copied());
    defer_recovery_only_items(&mut planned, &recovery_deferred);
    // Verified ordinary deltas coalesce with the planner's final claims and
    // rebase onto the real committed revisions: one final mutation per item,
    // every conflict action and immutable content version preserved.
    ordinary_work::coalesce(&remote, &ordinary, &mut planned.plan)?;
    // Coalescing puts ordinary observations first and can therefore move a
    // child's final claim ahead of its new parent, or a final name claim
    // ahead of the committed occupant that must vacate it. Restore those
    // catalog-write dependencies while retaining unrelated planner order.
    order_remote_operation_dependencies(&remote, &mut planned.plan)?;
    plan_enqueue_only_updates(ctx, &planning, &sources, &mut planned.plan, false)?;
    plan_enqueue_only_updates(ctx, &recovered_commands, &sources, &mut planned.plan, true)?;
    // Command materialization is added after the core plan's unresolved-item
    // filter, so it needs the same guard after both command sources. A refused
    // capture still owns the actual bytes; even a converged Restore/Resolve
    // must not update or invalidate that file until replacement work settles.
    if !unresolved_replacements.is_empty() {
        let mut allowed = Vec::with_capacity(planned.plan.local_actions.len());
        for action in planned.plan.local_actions.drain(..) {
            let uncaptured_preservation = action.action
                == hfdrive_core::reconcile::LocalActionKind::PreserveDirty
                && uncaptured_edits.contains_key(&action.item_id);
            if unresolved_replacements.contains(&action.item_id) && !uncaptured_preservation {
                planned.retain_base.insert(action.item_id);
            } else {
                allowed.push(action);
            }
        }
        planned.plan.local_actions = allowed;
    }
    if planning.is_empty()
        && !recovery_only
        && !remote_moved
        && planned.retain_base.is_empty()
        && planned.plan.local_actions.is_empty()
        && planned.plan.remote_ops.is_empty()
        && planned.plan.conflicts.is_empty()
    {
        // Even a quiet round rechecks local evidence and reconciles. Avoid
        // copying/resealing an unchanged namespace after that proof: the
        // durable seal at this head already exists. The verified complete
        // remote still **is** that sealed namespace, so it may accelerate the
        // next round's base (never a planning overlay or a rebuilt view).
        seal_unchanged_base(ctx, remote_key, head.head.commit_id, &remote).await?;
        return Ok(outcome);
    }
    let command_only_moves: HashSet<OperationId> = planning
        .iter()
        .filter(|entry| crate::sync::outbox::is_directory_conflict_resolution(entry))
        .map(|entry| entry.operation_id)
        .collect();
    let observation_items: HashMap<ItemId, ItemId> = recovered_candidate_items
        .iter()
        .filter_map(|(item, recovered)| {
            recovered.observed_source.map(|(source, _)| (*item, source))
        })
        .collect();
    let facts = bind_action_facts_for_round(
        ctx,
        &planned.plan,
        &sources,
        &command_only_moves,
        &observation_items,
    )
    .await?;
    if !unresolved_paths.is_empty() {
        let mut allowed = Vec::with_capacity(planned.plan.local_actions.len());
        for action in planned.plan.local_actions.drain(..) {
            let uncaptured_preservation = action.action
                == hfdrive_core::reconcile::LocalActionKind::PreserveDirty
                && uncaptured_edits.contains_key(&action.item_id);
            let blocked = !uncaptured_preservation
                && facts.get(&action.action_id).is_some_and(|fact| {
                    [&fact.source_path, &fact.target_path]
                        .into_iter()
                        .flatten()
                        .any(|path| unresolved_paths.contains(path))
                });
            if blocked {
                planned.retain_base.insert(action.item_id);
            } else {
                allowed.push(action);
            }
        }
        planned.plan.local_actions = allowed;
    }
    exclude_quarantined_operations(&mut planned, &sources, &ordinary.quarantined)?;

    // 4. No remote write needed (read-only, converged-only, remote-only):
    //    every action already depends on committed state, so it can be
    //    journaled and applied immediately.
    if !writable || planned.plan.remote_ops.is_empty() {
        plan::persist_plan_records(ctx.state, ctx.connection, &planned.plan, &facts).await?;
        finish_remote_application(
            ctx,
            &planning,
            &planned,
            &remote,
            remote_key,
            &head,
            &mut outcome,
            &recovered_marks,
        )
        .await?;
        return Ok(outcome);
    }

    // 5. One commit batch per round; later batches re-reconcile afterwards.
    //    A conflict winner and its preserved copy are indivisible: replacing
    //    the winner's ordinary key before the copy is durable would erase the
    //    only observation from which the next round could rebuild that copy.
    let mut batches = planned
        .plan
        .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
        .map_err(|error| PublishError::Plan(PlanError::Rejected(error.to_string())))?;
    let mut batch = batches.remove(0);
    keep_conflict_operations_together(&planned.plan, &remote, &mut batch)?;
    let selected_namespace =
        ordinary_work::apply_ops(&remote, &batch.remote_ops, &planned.plan.versions)?;
    let needs_bookkeeping_proof = planning.iter().any(|entry| {
        planned.outcomes.iter().any(|(operation, kind)| {
            *operation == entry.operation_id
                && matches!(
                    kind,
                    plan::IntentOutcomeKind::Converged
                        | plan::IntentOutcomeKind::Superseded
                        | plan::IntentOutcomeKind::Conflicted
                )
        })
    });
    let final_namespace = if needs_bookkeeping_proof {
        Some(ordinary_work::apply_ops(
            &remote,
            &planned.plan.remote_ops,
            &planned.plan.versions,
        )?)
    } else {
        None
    };
    let runnable_actions = actions_in_committed_namespace(&planned.plan, &selected_namespace);
    let batch_ops: BTreeSet<OperationId> = batch.operation_ids.iter().copied().collect();
    retain_deferred_peer_bases(
        &mut planned,
        &runnable_actions,
        &sources.base,
        &sources.remote,
    );

    // Conflict records are durable before external work, but local actions
    // are not runnable yet. Persist those only after this candidate commits;
    // otherwise a blocked round (or the controller's later apply pass) could
    // execute a placeholder against an unpublished version.
    let mut journal_plan = ReconcilePlan {
        workspace_id: planned.plan.workspace_id,
        mode: planned.plan.mode,
        remote_ops: Vec::new(),
        versions: planned.plan.versions.clone(),
        changes: Vec::new(),
        operation_ids: Vec::new(),
        local_actions: Vec::new(),
        conflicts: planned.plan.conflicts.clone(),
        aliases: Vec::new(),
        intents: Vec::new(),
    };
    plan::persist_plan_records(ctx.state, ctx.connection, &journal_plan, &facts).await?;

    // 6. Candidate with fresh immutable identifiers.
    let (candidate, bundle) =
        build_candidate(ctx, &head, &batch.remote_ops, &batch.changes, &planned.plan).await?;

    // 7. Persist candidate evidence before any external effect. Only the one
    //    GET body+ETag response can authorize the conditional write; a
    //    native-only head read never produces an ETag and never fabricates
    //    one.
    let expected_etag = head
        .etag
        .as_ref()
        .ok_or(PublishError::Remote(RemoteError::StorageSetupRequired))?;
    let etag = expected_etag.as_str().to_owned();
    let bundle_json = to_json(&bundle)?;
    let batch_items: BTreeSet<ItemId> = batch
        .remote_ops
        .iter()
        .map(|op| op.record.item_id)
        .collect();
    let mut round_entries = Vec::new();
    for entry in &planning {
        let intent_item = parse_intent(entry)
            .map_err(|_| PublishError::UnsupportedFormat)?
            .item_id();
        let selected_intent = batch_items.contains(&intent_item)
            && planned.plan.intents.iter().any(|outcome| {
                outcome.operation_id == entry.operation_id
                    && outcome.outcome == hfdrive_core::reconcile::IntentOutcomeKind::Published
            });
        if batch_ops.contains(&entry.operation_id)
            || selected_intent
            || bookkeeping_proven(
                entry,
                &planned,
                &selected_namespace,
                final_namespace.as_ref(),
                &superseded_before_capture,
            )
        {
            let updated = ctx
                .state
                .transition_outbox(
                    ctx.connection,
                    entry.operation_id,
                    OutboxTransition::MetadataReady {
                        candidate_commit: candidate.commit.commit_id,
                        candidate_head_json: bundle_json.clone(),
                        expected_etag: etag.clone(),
                    },
                )
                .await?;
            round_entries.push(updated);
        }
    }

    // 7b. Ordinary key publication before the `HEAD` write: the selected
    //     commit batch's final live content at its ordinary keys (guarded
    //     create/replace under the planning-captured guard, unchanged keys
    //     keep their exact bytes and validators) plus every cleanup
    //     transition's exact manual action. Ordinary bytes are never deleted
    //     here and there is no unguarded user write. A later batch's keys
    //     wait for their own later commit and can never block this one. An
    //     unlanded guarded write blocks the commit: the catalog never claims
    //     bytes that are not at their key, and the next round's planner
    //     preserves both versions.
    let batch_versions: Vec<hfdrive_core::reconcile::PlannedVersion> = {
        let batch_version_ids: BTreeSet<VersionId> = batch
            .remote_ops
            .iter()
            .filter_map(|op| op.record.content_version_id)
            .collect();
        planned
            .plan
            .versions
            .iter()
            .filter(|version| batch_version_ids.contains(&version.version_id))
            .cloned()
            .collect()
    };
    #[cfg(test)]
    tests::before_ordinary_publication();
    let ordinary_publication = ordinary_work::publish_ordinary(
        &ordinary_context(ctx, writable).await?,
        &remote,
        &batch.remote_ops,
        &batch_versions,
        &ordinary,
        &restore_items(&round_entries),
        &captured_snapshots(ctx, &round_entries).await?,
    )
    .await
    .and_then(|mut publication| {
        // Source-scoped failures retain their exact class through the ordinary
        // pass's unlanded/copy-barrier accounting. They still own the same
        // prepared-entry parking and retry path as any other publication error.
        match publication.source_error.take() {
            Some(error) => Err(error),
            None => Ok(publication),
        }
    });
    let ordinary_publication = match ordinary_publication {
        Ok(publication) => publication,
        Err(error) => {
            // Candidate identity has not been dispatched yet. Cross the legal
            // rebase edge before returning, so neither this error nor a later
            // interruption can leave prepared entries attempting to replace
            // MetadataReady evidence in place.
            let error = PublishError::Ordinary(error);
            park_for_rebase(ctx, &round_entries, RetryClass::None, None).await?;
            for entry in &round_entries {
                ctx.record_outbox_failure(entry.operation_id, &error).await;
            }
            return Err(error);
        }
    };
    outcome.ordinary_drift = outcome
        .ordinary_drift
        .saturating_add(u32::try_from(ordinary_publication.drift).unwrap_or(u32::MAX));
    outcome.ordinary_issues.extend(
        ordinary_publication
            .conflicts
            .iter()
            .map(|conflict| conflict.to_string()),
    );
    if ordinary_publication.unlanded > 0 {
        let blocked = ordinary_publication
            .conflicts
            .iter()
            .map(|conflict| conflict.key.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        park_for_rebase(ctx, &round_entries, RetryClass::None, None).await?;
        for entry in &round_entries {
            ctx.record_outbox_error(
                entry.operation_id,
                crate::sync::work_errors::codes::PUBLISH_PRECONDITION_FAILED,
                &format!(
                    "an ordinary key write could not land under its guard ({blocked}); re-reconciling to preserve both versions"
                ),
            )
            .await;
        }
        return Ok(outcome);
    }
    if ordinary_publication.cleanup_unlanded > 0 {
        // A peer-blocked cleanup is not a user-write conflict and not license
        // to seal its catalog deletion. The shared cleanup record is the
        // durable obligation; until it is installed (or the source settles),
        // park this candidate and retry without dispatching HEAD.
        park_for_rebase(ctx, &round_entries, RetryClass::None, None).await?;
        for entry in &round_entries {
            ctx.record_outbox_error(
                entry.operation_id,
                crate::sync::work_errors::codes::ORDINARY_CLEANUP_PENDING,
                "an ordinary cleanup obligation is not durable yet; retrying before HEAD",
            )
            .await;
        }
        return Ok(outcome);
    }

    // 8. Exactly one conditional write against the preserved base head. The
    //    candidate's durable commit row does not depend on outbox membership:
    //    an ordinary-only lost response therefore still has an identity to
    //    resolve on restart. While that row is Candidate, the published
    //    baseline is the temporary dispatched-candidate cursor; a successful
    //    settlement (or a precondition failure) replaces it with committed
    //    state before the round closes.
    persist_candidate_identity(ctx, &candidate).await?;
    let previous_published = baseline.published_commit;
    ctx.state
        .set_baseline(
            ctx.connection,
            BaselineKind::Published,
            Some(candidate.commit.commit_id),
        )
        .await?;
    let published = ctx.remote.publish(&head, candidate, ctx.cancel).await;
    let published = match published {
        Ok(result) => result,
        Err(error) => {
            // The new failure is recorded after the transitions above (which
            // clear stale errors), so this is the current failure.
            let error = PublishError::Remote(error);
            for entry in &round_entries {
                ctx.record_outbox_failure(entry.operation_id, &error).await;
            }
            return Err(error);
        }
    };
    match published {
        PublishResult::Committed(evidence) => {
            // The committed candidate is recorded exactly as the publication
            // evidence names it — never the round's old head, which would
            // seal a self-parented duplicate commit for an ordinary-only
            // batch with no local outbox entries.
            let commit_id = evidence.candidate_commit;
            // Only the actions whose exact target versions/locations exist in
            // this committed namespace enter the runnable journal. Later
            // batches remain in the pure plan and are rebuilt next round.
            journal_plan.local_actions = runnable_actions;
            plan::persist_plan_records(ctx.state, ctx.connection, &journal_plan, &facts).await?;
            finish_commit(
                ctx,
                &round_entries,
                &planned,
                &remote,
                &head,
                &batch,
                commit_id,
                &mut outcome,
            )
            .await?;
        }
        PublishResult::PreconditionFailed { current } => {
            ctx.state
                .set_baseline(ctx.connection, BaselineKind::Published, previous_published)
                .await?;
            // Re-reconcile against the fresh head; parking replaces candidate
            // evidence legally and keeps bound payloads bound. This is a real
            // publication failure (a racing writer won) and is recorded after
            // the parking transition that cleared stale errors.
            park_for_rebase(ctx, &round_entries, RetryClass::None, None).await?;
            for entry in &round_entries {
                ctx.record_outbox_error(
                    entry.operation_id,
                    crate::sync::work_errors::codes::PUBLISH_PRECONDITION_FAILED,
                    "the conditional publication lost its race; re-reconciling against the fresh head",
                )
                .await;
            }
            let _ = current;
        }
        PublishResult::Ambiguous(_) => {
            // The conditional write may or may not have landed; the entry is
            // parked for identity-based resolution. Recorded as the actual
            // uncertainty it is, never as a fabricated failure.
            // A future retry deadline: an absolute 500 would be in the past
            // and the parked entry would spin instead of backing off.
            park_for_rebase(
                ctx,
                &round_entries,
                RetryClass::Backoff,
                Some(now_ms() + 500),
            )
            .await?;
            for entry in &round_entries {
                ctx.record_outbox_error(
                    entry.operation_id,
                    crate::sync::work_errors::codes::PUBLISH_AMBIGUOUS,
                    "the conditional publication result is unknown; resolving by identity",
                )
                .await;
            }
        }
    }
    Ok(outcome)
}

type NameLocation = (Option<ItemId>, Vec<u8>);

fn committed_name_occupants(committed: &CatalogView) -> HashMap<NameLocation, ItemId> {
    committed
        .iter()
        .filter(|state| !state.deleted)
        .map(|state| {
            (
                (
                    state.parent_id,
                    hfdrive_core::names::collision_key(&state.name),
                ),
                state.item_id,
            )
        })
        .collect()
}

/// The committed occupant that must move or be deleted before this operation
/// can claim its final name. Coalescing replaces the core planner's final
/// record but must not discard this edge from its sequentially valid order.
fn name_vacating_dependency(
    ops: &[hfdrive_core::reconcile::RemoteOp],
    positions: &HashMap<ItemId, usize>,
    occupants: &HashMap<NameLocation, ItemId>,
    index: usize,
) -> Option<usize> {
    let record = &ops[index].record;
    if record.deleted {
        return None;
    }
    let target = (
        record.parent_id,
        hfdrive_core::names::collision_key(&record.name),
    );
    let occupant = occupants.get(&target)?;
    if *occupant == record.item_id {
        return None;
    }
    let &occupant_index = positions.get(occupant)?;
    let final_occupant = &ops[occupant_index].record;
    (final_occupant.deleted
        || final_occupant.parent_id != target.0
        || hfdrive_core::names::collision_key(&final_occupant.name) != target.1)
        .then_some(occupant_index)
}

/// Restores catalog-write dependencies disturbed by coalescing: a new parent
/// precedes its children, and a committed sibling vacates a name before
/// another item's final operation claims it. Unrelated operations retain the
/// core planner's order.
fn order_remote_operation_dependencies(
    committed: &CatalogView,
    plan: &mut ReconcilePlan,
) -> Result<(), PublishError> {
    fn visit(
        index: usize,
        ops: &[hfdrive_core::reconcile::RemoteOp],
        committed: &CatalogView,
        positions: &HashMap<ItemId, usize>,
        occupants: &HashMap<NameLocation, ItemId>,
        visiting: &mut BTreeSet<usize>,
        placed: &mut BTreeSet<usize>,
        ordered: &mut Vec<usize>,
    ) -> Result<(), PublishError> {
        if placed.contains(&index) {
            return Ok(());
        }
        if !visiting.insert(index) {
            return Err(PublishError::Plan(PlanError::Rejected(
                "catalog operation dependencies contain a cycle".to_owned(),
            )));
        }
        if let Some(dependency) = name_vacating_dependency(ops, positions, occupants, index) {
            visit(
                dependency, ops, committed, positions, occupants, visiting, placed, ordered,
            )?;
        }
        let record = &ops[index].record;
        if !record.deleted
            && let Some(parent) = record.parent_id
            && committed.get(parent).is_none_or(|state| state.deleted)
        {
            let Some(&parent_index) = positions.get(&parent) else {
                return Err(PublishError::Plan(PlanError::Rejected(
                    "a live operation's new parent is not committed".to_owned(),
                )));
            };
            if ops[parent_index].record.deleted {
                return Err(PublishError::Plan(PlanError::Rejected(
                    "a live operation's new parent is deleted".to_owned(),
                )));
            }
            visit(
                parent_index,
                ops,
                committed,
                positions,
                occupants,
                visiting,
                placed,
                ordered,
            )?;
        }
        visiting.remove(&index);
        placed.insert(index);
        ordered.push(index);
        Ok(())
    }

    let positions: HashMap<ItemId, usize> = plan
        .remote_ops
        .iter()
        .enumerate()
        .map(|(index, op)| (op.record.item_id, index))
        .collect();
    let occupants = committed_name_occupants(committed);
    let mut visiting = BTreeSet::new();
    let mut placed = BTreeSet::new();
    let mut ordered = Vec::with_capacity(plan.remote_ops.len());
    for index in 0..plan.remote_ops.len() {
        visit(
            index,
            &plan.remote_ops,
            committed,
            &positions,
            &occupants,
            &mut visiting,
            &mut placed,
            &mut ordered,
        )?;
    }
    if ordered.iter().enumerate().any(|(index, &old)| index != old) {
        let mut ops: Vec<Option<hfdrive_core::reconcile::RemoteOp>> =
            std::mem::take(&mut plan.remote_ops)
                .into_iter()
                .map(Some)
                .collect();
        plan.remote_ops = ordered
            .into_iter()
            .map(|index| ops[index].take().expect("each operation is placed once"))
            .collect();
    }
    Ok(())
}

fn record_operation_ids(record: &ItemRecord, ids: &mut BTreeSet<OperationId>) {
    ids.insert(record.item_revision);
    ids.insert(record.content_operation);
    ids.insert(record.location_operation);
    if let Some(deletion) = record.deletion_operation {
        ids.insert(deletion);
    }
}

fn versioned_state_equal(
    actual: &hfdrive_core::reconcile::ItemState,
    expected: &hfdrive_core::reconcile::ItemState,
) -> bool {
    actual.content_version_id == expected.content_version_id && actual.meaningful_equal(expected)
}

/// Adds every planned ancestor creation/location change needed to make a
/// target's full path committed. This is shared by record dependencies and by
/// a local-only action whose item has no remote operation of its own.
fn push_ancestor_dependencies(
    plan: &ReconcilePlan,
    committed: &CatalogView,
    positions: &HashMap<ItemId, usize>,
    mut ancestor: Option<ItemId>,
    pending: &mut Vec<usize>,
) -> Result<(), PublishError> {
    let mut visited = BTreeSet::new();
    while let Some(item) = ancestor {
        if !visited.insert(item) {
            return Err(PublishError::Plan(PlanError::Rejected(
                "a selected operation's ancestry contains a cycle".to_owned(),
            )));
        }
        if let Some(current) = committed.get(item).filter(|state| !state.deleted) {
            if let Some(&parent_index) = positions.get(&item) {
                let final_parent = &plan.remote_ops[parent_index].record;
                if final_parent.deleted
                    || final_parent.parent_id != current.parent_id
                    || final_parent.name != current.name
                {
                    pending.push(parent_index);
                }
                ancestor = final_parent.parent_id;
            } else {
                ancestor = current.parent_id;
            }
            continue;
        }
        let Some(&parent_index) = positions.get(&item) else {
            return Err(PublishError::Plan(PlanError::Rejected(
                "a selected operation's parent is not committed".to_owned(),
            )));
        };
        pending.push(parent_index);
        ancestor = plan.remote_ops[parent_index].record.parent_id;
    }
    Ok(())
}

/// Returns the operations that must accompany one selected record: the whole
/// connected preserved-conflict group, any name-vacating occupant, any
/// not-yet-committed parent creation, and every planned ancestor location
/// change needed by its local target. Pulling any member forward must not
/// manufacture an occupied/missing name, split preserved claims, or seal a
/// child whose local action was filtered out as uncommitted.
fn operation_dependency_closure(
    plan: &ReconcilePlan,
    committed: &CatalogView,
    positions: &HashMap<ItemId, usize>,
    occupants: &HashMap<NameLocation, ItemId>,
    conflict_operations: &HashMap<ItemId, BTreeSet<usize>>,
    start: usize,
) -> Result<BTreeSet<usize>, PublishError> {
    let mut closure = BTreeSet::new();
    let mut pending = vec![start];
    while let Some(index) = pending.pop() {
        if !closure.insert(index) {
            continue;
        }
        let record = &plan.remote_ops[index].record;
        if let Some(group) = conflict_operations.get(&record.item_id) {
            pending.extend(group.iter().copied());
        }
        if let Some(dependency) =
            name_vacating_dependency(&plan.remote_ops, positions, occupants, index)
        {
            pending.push(dependency);
        }
        if record.deleted {
            continue;
        }
        push_ancestor_dependencies(plan, committed, positions, record.parent_id, &mut pending)?;
    }
    Ok(closure)
}

fn ordinary_record_path(
    locations: &Locations,
    record: &ItemRecord,
) -> Option<hfdrive_core::storage::OrdinaryPath> {
    let mut components = Vec::new();
    let mut name = record.name.clone();
    let mut parent = record.parent_id;
    let mut depth = 0;
    while let Some(parent_id) = parent {
        if depth > 512 {
            return None;
        }
        components.push(name);
        let (grandparent, parent_name) = locations.get(&parent_id)?;
        name = parent_name.clone();
        parent = *grandparent;
        depth += 1;
    }
    components.reverse();
    hfdrive_core::storage::OrdinaryPath::new(components.join("/")).ok()
}

fn ordinary_state_path(
    locations: &Locations,
    state: &hfdrive_core::reconcile::ItemState,
) -> Option<hfdrive_core::storage::OrdinaryPath> {
    let path = action_path(locations, state)?;
    let mut components = Vec::new();
    for component in path.components() {
        let std::path::Component::Normal(component) = component else {
            return None;
        };
        components.push(component.to_str()?.to_owned());
    }
    hfdrive_core::storage::OrdinaryPath::new(components.join("/")).ok()
}

/// Removes every operation group touching a quarantined before/final path
/// before commit batching. Its conflict, name-vacating and ancestry closure
/// stays pending at the previous base, while an unrelated existing-file
/// replacement remains eligible for its own guarded HEAD commit.
fn exclude_quarantined_operations(
    planned: &mut PlannedRound,
    sources: &PlanSources,
    quarantined: &BTreeSet<hfdrive_core::storage::OrdinaryPath>,
) -> Result<(), PublishError> {
    if quarantined.is_empty() || planned.plan.remote_ops.is_empty() {
        return Ok(());
    }
    let positions: HashMap<ItemId, usize> = planned
        .plan
        .remote_ops
        .iter()
        .enumerate()
        .map(|(index, op)| (op.record.item_id, index))
        .collect();
    let occupants = committed_name_occupants(&sources.remote);
    let mut conflict_operations: HashMap<ItemId, BTreeSet<usize>> = HashMap::new();
    for conflict in &planned.plan.conflicts {
        let Some(preserved) = conflict.preserved_item_id else {
            continue;
        };
        let (Some(&contested), Some(&copy)) =
            (positions.get(&conflict.item_id), positions.get(&preserved))
        else {
            continue;
        };
        for item in [conflict.item_id, preserved] {
            conflict_operations
                .entry(item)
                .or_default()
                .extend([contested, copy]);
        }
    }
    let final_locations = target_locations(sources, &planned.plan);
    let before_locations: Locations = sources
        .remote
        .iter()
        .map(|item| (item.item_id, (item.parent_id, item.name.clone())))
        .collect();
    let mut blocked = BTreeSet::new();
    for (index, op) in planned.plan.remote_ops.iter().enumerate() {
        let final_blocked = ordinary_record_path(&final_locations, &op.record)
            .is_some_and(|path| ordinary_work::path_is_quarantined(&path, quarantined));
        let before_blocked = sources.remote.get(op.record.item_id).is_some_and(|before| {
            ordinary_state_path(&before_locations, before)
                .is_some_and(|path| ordinary_work::path_is_quarantined(&path, quarantined))
        });
        if final_blocked || before_blocked {
            blocked.extend(operation_dependency_closure(
                &planned.plan,
                &sources.remote,
                &positions,
                &occupants,
                &conflict_operations,
                index,
            )?);
        }
    }
    if blocked.is_empty() {
        return Ok(());
    }
    let blocked_items: HashSet<ItemId> = blocked
        .iter()
        .map(|&index| planned.plan.remote_ops[index].record.item_id)
        .collect();
    let mut blocked_operations = BTreeSet::new();
    for &index in &blocked {
        record_operation_ids(
            &planned.plan.remote_ops[index].record,
            &mut blocked_operations,
        );
    }
    for outcome in &planned.plan.intents {
        if blocked_items.contains(&outcome.item_id) {
            blocked_operations.insert(outcome.operation_id);
        }
    }
    let mut index = 0;
    planned.plan.remote_ops.retain(|_| {
        let keep = !blocked.contains(&index);
        index += 1;
        keep
    });
    let mut retained_items = blocked_items;
    planned.plan.local_actions.retain(|action| {
        let blocked = retained_items.contains(&action.item_id)
            || action.target.as_ref().is_some_and(|target| {
                ordinary_state_path(&final_locations, target)
                    .is_some_and(|path| ordinary_work::path_is_quarantined(&path, quarantined))
            });
        if blocked {
            retained_items.insert(action.item_id);
        }
        !blocked
    });
    planned
        .outcomes
        .retain(|(operation, _)| !blocked_operations.contains(operation));
    planned.retain_base.extend(retained_items);
    Ok(())
}

/// Keeps every preserved claim in a connected conflict group in the same
/// commit, keeps a final name claim behind the operation vacating that name,
/// and keeps a selected child with any ancestor move required by its local
/// action. Split conflicts and local-only child-action prerequisites are
/// selected first; unrelated intervening work fills only the remaining
/// capacity and otherwise re-plans next round. There is no artificial
/// contiguous-prefix requirement.
fn keep_conflict_operations_together(
    plan: &ReconcilePlan,
    committed: &CatalogView,
    batch: &mut hfdrive_core::reconcile::CommitBatch,
) -> Result<(), PublishError> {
    let positions: HashMap<ItemId, usize> = plan
        .remote_ops
        .iter()
        .enumerate()
        .map(|(index, op)| (op.record.item_id, index))
        .collect();
    let occupants = committed_name_occupants(committed);
    // One contested item can have separate content and location losers. An
    // adjacency set, rather than one pair per item, retains the complete
    // connected component regardless of which member crosses the boundary.
    let mut conflict_operations: HashMap<ItemId, BTreeSet<usize>> = HashMap::new();
    for conflict in &plan.conflicts {
        let Some(preserved) = conflict.preserved_item_id else {
            continue;
        };
        let (Some(&contested), Some(&copy)) =
            (positions.get(&conflict.item_id), positions.get(&preserved))
        else {
            continue;
        };
        for item in [conflict.item_id, preserved] {
            conflict_operations
                .entry(item)
                .or_default()
                .extend([contested, copy]);
        }
    }
    // The originally selected records are identified by their plan positions,
    // never by a positional prefix: the incoming batch can hold any selected
    // subset (a split conflict group's claim alone, for example), and each
    // selected record's dependency closure must still join it.
    let original: BTreeSet<usize> = batch
        .remote_ops
        .iter()
        .map(|op| {
            positions.get(&op.record.item_id).copied().ok_or_else(|| {
                PublishError::Plan(PlanError::Rejected(
                    "a selected batch operation is not in the plan".to_owned(),
                ))
            })
        })
        .collect::<Result<_, PublishError>>()?;
    let split = plan.conflicts.iter().find_map(|conflict| {
        let preserved = conflict.preserved_item_id?;
        let &contested = positions.get(&conflict.item_id)?;
        let &copy = positions.get(&preserved)?;
        (original.contains(&contested) != original.contains(&copy)).then_some(contested)
    });

    let mut selected = BTreeSet::new();
    let mut operation_ids = BTreeSet::new();
    if let Some(contested) = split {
        selected = operation_dependency_closure(
            plan,
            committed,
            &positions,
            &occupants,
            &conflict_operations,
            contested,
        )?;
        for &index in &selected {
            record_operation_ids(&plan.remote_ops[index].record, &mut operation_ids);
        }
        if selected.len() > format::MAX_COMMIT_OPERATIONS
            || operation_ids.len() > format::MAX_COMMIT_OPERATIONS
        {
            return Err(PublishError::Plan(PlanError::Rejected(
                "a dependent conflict group exceeds one commit's bounds".to_owned(),
            )));
        }
    }

    // A peer-committed child can need only a local placeholder action, with
    // no remote operation of its own. If its target version is already in the
    // committed view, advancing the base without either running that action
    // or committing its ancestor move would permanently filter the action
    // out. Reserve those ancestor prerequisites before unrelated bulk work;
    // their own closure also retains name-vacating and conflict dependencies.
    let mut action_prerequisites = Vec::new();
    for action in &plan.local_actions {
        if action.action == hfdrive_core::reconcile::LocalActionKind::PreserveDirty {
            continue;
        }
        let Some(target) = action.target.as_ref() else {
            continue;
        };
        // The peer's content version is committed, but the final local path
        // can still depend on this item's own pending location operation (a
        // file x -> y move), not only on an ancestor's. Select that operation
        // with the action: otherwise a full unrelated first batch seals the
        // peer version at x, filters the update at y, and the next round
        // mistakes the unapplied peer version for the agreed local base.
        if committed
            .get(action.item_id)
            .is_some_and(|current| current.content_version_id == target.content_version_id)
            && let Some(&own_operation) = positions.get(&action.item_id)
        {
            action_prerequisites.push(own_operation);
        }
        // Location dependencies are independent of whether the child's
        // content version already matches HEAD. A deferred peer update still
        // needs its parent move selected in the same first batch.
        push_ancestor_dependencies(
            plan,
            committed,
            &positions,
            target.parent_id,
            &mut action_prerequisites,
        )?;
    }
    action_prerequisites.sort_unstable();
    action_prerequisites.dedup();

    // Fill the remaining capacity from the original first batch. Every
    // addition is its own complete conflict/name/ancestry closure. If the
    // first selected child needs a later ancestor, the two travel together;
    // if an unrelated addition no longer fits, it re-plans next round.
    for index in action_prerequisites
        .into_iter()
        .chain(original.iter().copied())
    {
        let addition = operation_dependency_closure(
            plan,
            committed,
            &positions,
            &occupants,
            &conflict_operations,
            index,
        )?;
        let new = addition.difference(&selected).count();
        if new == 0 {
            continue;
        }
        let mut next_ids = operation_ids.clone();
        for &added in addition.difference(&selected) {
            record_operation_ids(&plan.remote_ops[added].record, &mut next_ids);
        }
        if selected.len() + new > format::MAX_COMMIT_OPERATIONS
            || next_ids.len() > format::MAX_COMMIT_OPERATIONS
        {
            if selected.is_empty() {
                return Err(PublishError::Plan(PlanError::Rejected(
                    "a dependent operation group exceeds one commit's bounds".to_owned(),
                )));
            }
            break;
        }
        selected.extend(addition);
        operation_ids = next_ids;
    }

    batch.remote_ops = selected
        .iter()
        .map(|&index| plan.remote_ops[index].clone())
        .collect();
    batch.operation_ids = operation_ids.into_iter().collect();
    batch.changes = batch
        .remote_ops
        .iter()
        .map(|op| format::ItemChange {
            item_id: op.record.item_id,
            change: op.change,
            old_revision: op.old_revision,
            new_revision: op.record.item_revision,
        })
        .collect();
    batch.changes.sort_by_key(|change| change.item_id);
    Ok(())
}

type ActionLocations = HashMap<ItemId, (Option<ItemId>, String, bool)>;

/// A child's own record can be committed while its final parent path is still
/// speculative (for example, a child creation selected before a deferred
/// parent rename). Compare every ancestor's final location with the selected
/// committed namespace before journaling the child at its bound target path.
fn ancestors_are_committed(
    target: &hfdrive_core::reconcile::ItemState,
    selected: &CatalogView,
    final_locations: &ActionLocations,
) -> bool {
    let mut parent = target.parent_id;
    let mut visited = BTreeSet::new();
    while let Some(item) = parent {
        if !visited.insert(item) {
            return false;
        }
        let (Some(expected), Some(actual)) = (final_locations.get(&item), selected.get(item))
        else {
            return false;
        };
        if actual.kind != ItemKind::Directory
            || actual.deleted
            || expected.2
            || actual.parent_id != expected.0
            || actual.name != expected.1
        {
            return false;
        }
        parent = expected.0;
    }
    true
}

/// True when an action's exact materialization target exists in the selected
/// committed namespace. Content equality alone is insufficient: an equal
/// payload under an older version cannot satisfy a placeholder that will
/// fetch the new, not-yet-committed version record.
fn action_is_committed(
    action: &hfdrive_core::reconcile::LocalAction,
    selected: &CatalogView,
    final_locations: &ActionLocations,
) -> bool {
    use hfdrive_core::reconcile::LocalActionKind;
    match action.action {
        LocalActionKind::DeletePlaceholder => selected
            .get(action.item_id)
            .is_some_and(|state| state.deleted),
        LocalActionKind::PreserveDirty => false,
        LocalActionKind::CreatePlaceholder
        | LocalActionKind::Rename
        | LocalActionKind::UpdatePlaceholder => action.target.as_ref().is_some_and(|target| {
            selected
                .get(action.item_id)
                .is_some_and(|committed| versioned_state_equal(committed, target))
                && ancestors_are_committed(target, selected, final_locations)
        }),
    }
}

/// Retains the previous local base for a peer-backed action whose own item
/// was not committed and whose target namespace was not selected. Without
/// this, sealing the peer's new content makes a later local move intent look
/// fully materialized even though its update never ran.
fn retain_deferred_peer_bases(
    planned: &mut PlannedRound,
    runnable: &[hfdrive_core::reconcile::LocalAction],
    base: &CatalogView,
    committed: &CatalogView,
) {
    let runnable_items: HashSet<ItemId> = runnable.iter().map(|action| action.item_id).collect();
    for action in &planned.plan.local_actions {
        if action.action == hfdrive_core::reconcile::LocalActionKind::PreserveDirty
            || runnable_items.contains(&action.item_id)
        {
            continue;
        }
        let peer_update = action.target.as_ref().is_some_and(|target| {
            committed.get(action.item_id).is_some_and(|peer| {
                target.content_version_id == peer.content_version_id
                    && base.get(action.item_id).map(|old| old.content_version_id)
                        != Some(peer.content_version_id)
            })
        });
        if peer_update {
            planned.retain_base.insert(action.item_id);
        }
    }
}

fn defer_recovery_only_items(planned: &mut PlannedRound, deferred: &HashSet<ItemId>) {
    if deferred.is_empty() {
        return;
    }
    planned
        .plan
        .local_actions
        .retain(|action| !deferred.contains(&action.item_id));
    planned.retain_base.extend(deferred.iter().copied());
}

/// A pending directory move has already changed the physical location of its
/// whole subtree. During unrelated candidate recovery, defer every descendant
/// action and base as well as the move itself: planning a peer child edit at
/// the old registry path would otherwise inspect absence and invent a delete.
fn defer_pending_move_subtrees(
    base: &CatalogView,
    remote: &CatalogView,
    pending_moves: &HashSet<ItemId>,
    deferred: &mut HashSet<ItemId>,
) {
    let mut children: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for item in base.iter().chain(remote.iter()) {
        if let Some(parent) = item.parent_id {
            let children = children.entry(parent).or_default();
            if !children.contains(&item.item_id) {
                children.push(item.item_id);
            }
        }
    }
    for root in pending_moves {
        let is_directory = base
            .get(*root)
            .into_iter()
            .chain(remote.get(*root))
            .any(|state| state.kind == ItemKind::Directory);
        if !is_directory {
            continue;
        }
        let mut pending = vec![*root];
        let mut visited = HashSet::new();
        while let Some(item) = pending.pop() {
            if !visited.insert(item) {
                continue;
            }
            deferred.insert(item);
            if let Some(descendants) = children.get(&item) {
                pending.extend(descendants.iter().copied());
            }
        }
    }
}

/// Selects only actions runnable against the actual committed batch. Dirty
/// preservation travels with its destructive replacement, never ahead of it.
fn actions_in_committed_namespace(
    plan: &ReconcilePlan,
    selected: &CatalogView,
) -> Vec<hfdrive_core::reconcile::LocalAction> {
    let mut final_locations: ActionLocations = selected
        .iter()
        .map(|state| {
            (
                state.item_id,
                (state.parent_id, state.name.clone(), state.deleted),
            )
        })
        .collect();
    for op in &plan.remote_ops {
        final_locations.insert(
            op.record.item_id,
            (
                op.record.parent_id,
                op.record.name.clone(),
                op.record.deleted,
            ),
        );
    }
    let replacements: BTreeSet<ItemId> = plan
        .local_actions
        .iter()
        .filter(|action| {
            action.action != hfdrive_core::reconcile::LocalActionKind::PreserveDirty
                && action_is_committed(action, selected, &final_locations)
        })
        .map(|action| action.item_id)
        .collect();
    let paired_preservation: BTreeSet<ItemId> = plan
        .local_actions
        .iter()
        .filter(|action| action.action != hfdrive_core::reconcile::LocalActionKind::PreserveDirty)
        .map(|action| action.item_id)
        .collect();
    plan.local_actions
        .iter()
        .filter(|action| {
            if action.action == hfdrive_core::reconcile::LocalActionKind::PreserveDirty {
                replacements.contains(&action.item_id)
                    || !paired_preservation.contains(&action.item_id)
            } else {
                action_is_committed(action, selected, &final_locations)
            }
        })
        .cloned()
        .collect()
}

fn namespace_matches(selected: &CatalogView, final_namespace: &CatalogView, item: ItemId) -> bool {
    match final_namespace.get(item) {
        Some(expected) => selected
            .get(item)
            .is_some_and(|actual| actual.meaningful_equal(expected)),
        None => selected.get(item).is_none(),
    }
}

/// Admits a non-publishing outcome only when the selected commit, not the
/// complete speculative overlay, proves it. A conflicted intent additionally
/// needs its preserved copy: closing the source operation before that copy is
/// committed would discard the next round's only durable claim to the loser.
fn bookkeeping_proven(
    entry: &OutboxEntry,
    planned: &PlannedRound,
    selected: &CatalogView,
    final_namespace: Option<&CatalogView>,
    superseded_before_capture: &HashSet<OperationId>,
) -> bool {
    let Some((_, kind)) = planned
        .outcomes
        .iter()
        .find(|(operation, _)| *operation == entry.operation_id)
    else {
        return false;
    };
    if matches!(
        kind,
        plan::IntentOutcomeKind::Published | plan::IntentOutcomeKind::Deferred
    ) {
        return false;
    }
    let Some(final_namespace) = final_namespace else {
        return false;
    };
    let Ok(intent) = parse_intent(entry) else {
        return false;
    };
    let item = intent.item_id();
    match kind {
        plan::IntentOutcomeKind::Converged | plan::IntentOutcomeKind::Superseded => {
            // An uncaptured edit has no payload proof of its own. It may join
            // the selected commit only as bookkeeping for a later deletion.
            // Usually that deletion is the selected tombstone. A create that
            // never existed in either verified namespace needs no tombstone:
            // its exact later local deletion plus proven absence in both the
            // selected and final namespaces is the complete closure evidence.
            let deletion_proven = entry.object_ref.is_some()
                || !intent.has_content()
                || selected.get(item).is_some_and(|state| state.deleted)
                || (superseded_before_capture.contains(&entry.operation_id)
                    && selected.get(item).is_none()
                    && final_namespace.get(item).is_none());
            deletion_proven && namespace_matches(selected, final_namespace, item)
        }
        plan::IntentOutcomeKind::Conflicted => {
            if !namespace_matches(selected, final_namespace, item) {
                return false;
            }
            let conflict = planned
                .plan
                .intents
                .iter()
                .find(|outcome| outcome.operation_id == entry.operation_id)
                .and_then(|outcome| outcome.conflict_id)
                .and_then(|conflict_id| {
                    planned
                        .plan
                        .conflicts
                        .iter()
                        .find(|conflict| conflict.conflict_id == conflict_id)
                });
            conflict.is_some_and(|conflict| {
                conflict.preserved_item_id.is_none_or(|preserved| {
                    final_namespace.get(preserved).is_some()
                        && namespace_matches(selected, final_namespace, preserved)
                })
            })
        }
        plan::IntentOutcomeKind::Published | plan::IntentOutcomeKind::Deferred => false,
    }
}

fn group_by_candidate(entries: &[OutboxEntry]) -> Vec<Vec<OutboxEntry>> {
    let mut groups: Vec<(CommitId, Vec<OutboxEntry>)> = Vec::new();
    for entry in entries {
        let Some(commit) = entry.candidate_commit else {
            continue;
        };
        match groups.iter_mut().find(|(id, _)| *id == commit) {
            Some((_, group)) => group.push(entry.clone()),
            None => groups.push((commit, vec![entry.clone()])),
        }
    }
    groups.into_iter().map(|(_, group)| group).collect()
}

pub(crate) type AncestryVerdicts = HashMap<(CommitId, CommitId), bool>;

/// A Published/LocalApplyPending row still drives candidate reconstruction
/// until the applied base contains that candidate. The common pre-candidate
/// bases need no remote walk; a later applied commit must prove ancestry so
/// an older pending row cannot overlay its stale candidate on newer work.
pub(crate) async fn candidate_recovery_pending<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    baseline: &hfdrive_state::PublicationBaseline,
    entry: &OutboxEntry,
    verdicts: &mut AncestryVerdicts,
) -> Result<bool, PublishError> {
    let Some(candidate) = entry.candidate_commit else {
        return Ok(false);
    };
    let Some(applied) = baseline.applied_commit else {
        return Ok(true);
    };
    if applied == candidate {
        return Ok(false);
    }
    if entry.base_commit == Some(applied) {
        return Ok(true);
    }
    // `published_commit` is only the last dispatched cursor. A later
    // remote-only round may seal a descendant before this row is cleaned up;
    // once applied ancestry contains the candidate its old move must not be
    // overlaid again.
    let bundle: CandidateBundle = serde_json::from_value(
        entry
            .candidate_head_json
            .clone()
            .ok_or(PublishError::UnsupportedFormat)?,
    )
    .map_err(|_| PublishError::UnsupportedFormat)?;
    let commit = bundle.commit_v1()?;
    if commit.commit_id != candidate {
        return Err(PublishError::UnsupportedFormat);
    }
    if commit.parent_commit_id == Some(applied) {
        return Ok(true);
    }
    let key = (applied, candidate);
    if let Some(contains) = verdicts.get(&key) {
        return Ok(!contains);
    }
    let contains =
        exact_candidate_in_ancestry(ctx, applied, candidate, commit.parent_commit_id).await?;
    verdicts.insert(key, contains);
    Ok(!contains)
}

const ANCESTRY_SEARCH_BATCH: usize = 128;

/// Finds the exact candidate commit, never merely a descendant that adopted
/// one of its operation IDs. Batches bound remote reads and Brent's algorithm
/// bounds cycle-detection memory to two cursors; exhausting a batch continues
/// at the next unread parent rather than restarting at HEAD or proving absence.
async fn exact_candidate_in_ancestry<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    from: CommitId,
    candidate: CommitId,
    known_parent: Option<CommitId>,
) -> Result<bool, PublishError> {
    // Brent's cycle detection keeps one tortoise cursor and constant counters;
    // unlike a visited set, its memory does not grow with offline history.
    // The hare still validates and classifies every commit on the walked path,
    // so exact-candidate and known-parent termination are unchanged.
    let mut tortoise = from;
    let mut hare = from;
    let mut power = 1usize;
    let mut distance = 0usize;
    loop {
        for _ in 0..ANCESTRY_SEARCH_BATCH {
            let body = ctx
                .remote
                .read_metadata(MetadataRecord::Commit(hare), ctx.cancel)
                .await?;
            let commit =
                format::from_commit_bytes(&body).map_err(|_| PublishError::UnsupportedFormat)?;
            if commit.commit_id != hare || commit.workspace_id != ctx.workspace {
                return Err(PublishError::UnsupportedFormat);
            }
            if hare == candidate {
                return Ok(true);
            }
            // Reaching the candidate's already-known parent without first
            // seeing the candidate proves this candidate is not on the walked
            // branch. Do not reread the remaining shared ancestry once per
            // parked entry or candidate.
            if known_parent == Some(hare) {
                return Ok(false);
            }
            let Some(parent) = commit.parent_commit_id else {
                return Ok(false);
            };
            if parent == tortoise {
                // The tortoise was already validated and classified when the
                // hare first visited it, so reaching it again is a cycle, not
                // a newly discovered candidate or known parent.
                return Err(PublishError::UnsupportedFormat);
            }
            hare = parent;
            distance += 1;
            if distance == power {
                tortoise = hare;
                power = power.checked_mul(2).unwrap_or(usize::MAX);
                distance = 0;
            }
        }
    }
}

/// Resolves the latest dispatched candidate, including one with no outbox
/// membership. A Candidate row is never treated as committed merely because
/// it was our dispatch: only the exact live HEAD or the exact candidate commit
/// in committed ancestry proves that. An absent candidate releases the
/// temporary cursor so normal reconciliation can mint a fresh candidate.
async fn resolve_dispatched_candidate<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    baseline: &mut hfdrive_state::PublicationBaseline,
    head: &RemoteHead,
    outcome: &mut RoundOutcome,
) -> Result<(), PublishError> {
    let Some(candidate_id) = baseline.published_commit else {
        return Ok(());
    };
    let Some(candidate) = ctx.state.commit(ctx.connection, candidate_id).await? else {
        return Ok(());
    };
    if candidate.status != CommitStatus::Candidate {
        return Ok(());
    }
    let committed = (head.head.commit_id == candidate_id
        || exact_candidate_in_ancestry(
            ctx,
            head.head.commit_id,
            candidate_id,
            candidate.parent_id,
        )
        .await?)
        .then_some(candidate_id);
    if committed.is_some() {
        ctx.state
            .set_commit_status(ctx.connection, candidate_id, CommitStatus::Committed)
            .await?;
        outcome.committed.push(candidate_id);
    } else {
        ctx.state
            .set_baseline(
                ctx.connection,
                BaselineKind::Published,
                baseline.applied_commit,
            )
            .await?;
        baseline.published_commit = baseline.applied_commit;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Crash-safe resolution of dispatched candidates (identity only, no writes)
// ---------------------------------------------------------------------------

/// One deferred placeholder conversion. Every member of a candidate shares
/// the same immutable catalog view; only the entry and committed item whose
/// identity must be marked are retained per operation.
struct RecoveredMark {
    entry: OutboxEntry,
    item: ItemId,
    candidate: Arc<CatalogView>,
    /// A preserved base location needs its guarded rename before conversion.
    /// Other captures may already have converted against their candidate;
    /// they are still checked against a selected descendant version below.
    deferred_conversion: bool,
}

type RecoveredMarks = std::collections::BTreeMap<OperationId, RecoveredMark>;

fn recovered_mark_needs_finish(mark: &RecoveredMark, committed: &CatalogView) -> bool {
    if mark.deferred_conversion {
        return true;
    }
    let candidate = mark.candidate.get(mark.item);
    let current = committed.get(mark.item);
    !matches!((candidate, current), (Some(candidate), Some(current)) if versioned_state_equal(current, candidate))
}

fn recovered_marks_need_finish(marks: &RecoveredMarks, committed: &CatalogView) -> bool {
    marks
        .values()
        .any(|mark| recovered_mark_needs_finish(mark, committed))
}

/// The parked entry's exact dispatched candidate when that commit is provably
/// in committed ancestry. A descendant rename may carry the same adopted
/// operation ID, but it is not the candidate and cannot settle this entry.
/// `None` means "not found": the entry re-plans with fresh identifiers, which
/// is safe without proof of absence — a change that already landed converges
/// against the current namespace instead of rewriting it.
async fn classify_parked<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
) -> Result<Option<CommitId>, PublishError> {
    let Some(bundle_json) = entry.candidate_head_json.clone() else {
        return Ok(None);
    };
    let bundle: CandidateBundle =
        serde_json::from_value(bundle_json).map_err(|_| PublishError::UnsupportedFormat)?;
    let commit = bundle.commit_v1()?;
    let Some(head) = read_valid_head(ctx).await? else {
        return Ok(None);
    };
    if head.head.commit_id == commit.commit_id
        || exact_candidate_in_ancestry(
            ctx,
            head.head.commit_id,
            commit.commit_id,
            commit.parent_commit_id,
        )
        .await?
    {
        return Ok(Some(commit.commit_id));
    }
    Ok(None)
}

/// Resumes one candidate-commit group after a crash. The exact committed
/// candidate continues every member to local application. Otherwise each
/// prepared entry crosses MetadataReady -> PublishUnknown before re-planning,
/// so an interruption before candidate persistence cannot strand an illegal
/// MetadataReady -> MetadataReady transition. No remote mutation happens here.
async fn resume_group<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    group: &[OutboxEntry],
    planning: &mut Vec<OutboxEntry>,
    outcome: &mut RoundOutcome,
    recovered: &mut HashMap<ItemId, plan::RecoveredCandidateItem>,
    recovered_marks: &mut RecoveredMarks,
    recovered_commands: &mut Vec<OutboxEntry>,
) -> Result<(), PublishError> {
    let Some(first) = group.first() else {
        return Ok(());
    };
    let committed = match first.candidate_head_json.as_ref() {
        Some(bundle_json) => {
            let bundle: CandidateBundle = serde_json::from_value(bundle_json.clone())
                .map_err(|_| PublishError::UnsupportedFormat)?;
            let commit = bundle.commit_v1()?;
            match read_valid_head(ctx).await? {
                Some(head) => (head.head.commit_id == commit.commit_id
                    || exact_candidate_in_ancestry(
                        ctx,
                        head.head.commit_id,
                        commit.commit_id,
                        commit.parent_commit_id,
                    )
                    .await?)
                    .then_some(commit.commit_id),
                None => None,
            }
        }
        None => None,
    };
    match committed {
        Some(commit_id) => {
            settle_committed_group(
                ctx,
                group,
                commit_id,
                outcome,
                recovered,
                recovered_marks,
                recovered_commands,
            )
            .await?;
        }
        None => {
            for entry in group {
                if entry.state == OutboxState::MetadataReady {
                    let parked = ctx
                        .state
                        .transition_outbox(
                            ctx.connection,
                            entry.operation_id,
                            OutboxTransition::PublishUnknown {
                                retry_class: RetryClass::None,
                                next_attempt_at_ms: None,
                            },
                        )
                        .await?;
                    planning.push(parked);
                } else if matches!(
                    entry.state,
                    OutboxState::Published | OutboxState::LocalApplyPending
                ) {
                    return Err(RemoteError::RemoteContentUnavailable.into());
                } else {
                    planning.push(entry.clone());
                }
            }
        }
    }
    Ok(())
}

/// Resolves every PublishUnknown entry of one candidate with one HEAD read
/// and one bounded ancestry walk. An absent candidate simply re-plans every
/// member; a committed candidate also recovers its captured local creates
/// before any remote-only occupant classification can run.
async fn resolve_parked_group<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    group: &[OutboxEntry],
    planning: &mut Vec<OutboxEntry>,
    outcome: &mut RoundOutcome,
    recovered: &mut HashMap<ItemId, plan::RecoveredCandidateItem>,
    recovered_marks: &mut RecoveredMarks,
    recovered_commands: &mut Vec<OutboxEntry>,
) -> Result<(), PublishError> {
    let Some(first) = group.first() else {
        return Ok(());
    };
    if let Some(commit_id) = classify_parked(ctx, first).await? {
        settle_committed_group(
            ctx,
            group,
            commit_id,
            outcome,
            recovered,
            recovered_marks,
            recovered_commands,
        )
        .await?;
    } else {
        planning.extend(group.iter().cloned());
    }
    Ok(())
}

/// Loads the exact committed candidate namespace once for its whole outbox
/// group. The persisted bundle names the candidate whose identity was proved
/// in committed ancestry; its commit body binds the catalog root.
async fn committed_candidate_view<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
    commit_id: CommitId,
) -> Result<CatalogView, PublishError> {
    let bundle_json = entry
        .candidate_head_json
        .clone()
        .ok_or(PublishError::UnsupportedFormat)?;
    let bundle: CandidateBundle =
        serde_json::from_value(bundle_json).map_err(|_| PublishError::UnsupportedFormat)?;
    let head = bundle.head_v1()?;
    RemoteIdentity {
        workspace: ctx.workspace,
        root_item: ctx.root_item_id,
    }
    .check_head(&head)?;
    let commit = bundle.commit_v1()?;
    if head.commit_id != commit_id
        || commit.commit_id != commit_id
        || commit.workspace_id != ctx.workspace
    {
        return Err(PublishError::UnsupportedFormat);
    }
    let source = plan::RemoteDigests::new(ctx.remote, ctx.workspace);
    let mut digests = plan::DigestResolver::new(&source, ctx.cancel);
    plan::build_remote_view(
        ctx.remote,
        CatalogRoot::from_digest(commit.catalog_root),
        &mut digests,
        ctx.cancel,
    )
    .await
    .map_err(PublishError::Plan)
}

/// Reloads every durable dispatched member of the candidate, including members
/// that reached `Complete` during an interrupted recovery. The immutable
/// commit's operation list is the membership proof, so completed members are
/// point queries by operation identity rather than a scan of unrelated outbox
/// history. Active bookkeeping-only members arrive in `group`; completed ones
/// need no capture/base reconstruction. Generation order closes superseded
/// captures before the final capture they superseded.
async fn whole_candidate_group<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    group: &[OutboxEntry],
    commit_id: CommitId,
) -> Result<Vec<OutboxEntry>, PublishError> {
    let bundle: CandidateBundle = serde_json::from_value(
        group
            .first()
            .and_then(|entry| entry.candidate_head_json.clone())
            .ok_or(PublishError::UnsupportedFormat)?,
    )
    .map_err(|_| PublishError::UnsupportedFormat)?;
    let commit = bundle.commit_v1()?;
    if commit.commit_id != commit_id {
        return Err(PublishError::UnsupportedFormat);
    }
    let mut members: std::collections::BTreeMap<OperationId, OutboxEntry> = group
        .iter()
        .cloned()
        .map(|entry| (entry.operation_id, entry))
        .collect();
    for operation in commit.operation_ids {
        if members.contains_key(&operation) {
            continue;
        }
        if let Some(entry) = ctx.state.outbox_entry(ctx.connection, operation).await?
            && entry.candidate_commit == Some(commit_id)
        {
            members.insert(operation, entry);
        }
    }
    let mut members: Vec<OutboxEntry> = members.into_values().collect();
    members.sort_by_key(|entry| (entry.observed_generation, entry.operation_id));
    Ok(members)
}

/// The exact local content binding an entry can prove during candidate
/// recovery. Only a captured upload's durable object proves Explorer already
/// holds that content. Restore/Resolve enqueue a remote historical version;
/// their object binding says nothing about the local file's current bytes.
fn locally_bound_version(entry: &OutboxEntry, intent: &SyncIntent) -> Option<VersionId> {
    if entry.object_ref.is_some() {
        intent
            .pending_content()
            .and_then(|content| VersionId::from_uuid(content.version_id).ok())
    } else {
        None
    }
}

/// Finds the committed owner of one captured operation by the components that
/// operation actually won. Equal bytes can converge to a peer version while
/// the local move still wins the name; a losing rename can also leave the same
/// selected content on both the original and its conflict copy. The local
/// location operation distinguishes the physical loser in the latter case,
/// while digest/size verification covers the converged-version former case.
fn committed_capture_state(
    candidate: &CatalogView,
    original: ItemId,
    operation: OperationId,
    location_operation: Option<OperationId>,
    version: VersionId,
    sha256: hfdrive_core::storage::Sha256Digest,
    size: u64,
) -> Result<&hfdrive_core::reconcile::ItemState, PublishError> {
    let bytes_match = |state: &&hfdrive_core::reconcile::ItemState| {
        state.content_sha256 == Some(sha256) && state.content_size == Some(size)
    };
    let content_winner = |state: &&hfdrive_core::reconcile::ItemState| {
        state.content_version_id == Some(version) && state.content_operation == operation
    };
    // A local location claim identifies the physical file even when another
    // row carries the same content operation. Prefer it over content-only
    // matches; this is what separates a rename-conflict copy from its winner.
    let mut locations = candidate.iter().filter(|state| {
        bytes_match(state)
            && (state.location_operation == operation
                || location_operation == Some(state.location_operation))
            && (state.item_id == original || content_winner(state))
    });
    if let Some(state) = locations.next() {
        if locations.next().is_some() {
            return Err(PublishError::UnsupportedFormat);
        }
        return Ok(state);
    }
    let mut contents = candidate
        .iter()
        .filter(|state| bytes_match(state) && content_winner(state));
    let state = contents.next().ok_or(PublishError::UnsupportedFormat)?;
    if contents.next().is_some() {
        return Err(PublishError::UnsupportedFormat);
    }
    Ok(state)
}

/// True when the candidate tombstone is covered by this group's own delete,
/// either on the item or on an ancestor whose subtree deletion tombstoned it.
fn deletion_is_locally_proven(
    candidate: &CatalogView,
    deletion_operations: &HashMap<ItemId, BTreeSet<OperationId>>,
    item: ItemId,
) -> bool {
    let Some(operation) = candidate
        .get(item)
        .and_then(|state| state.deletion_operation)
    else {
        return false;
    };
    let mut current = Some(item);
    let mut visited = BTreeSet::new();
    while let Some(id) = current {
        if !visited.insert(id) {
            return false;
        }
        let Some(state) = candidate.get(id) else {
            return false;
        };
        if state.deleted
            && state.deletion_operation == Some(operation)
            && deletion_operations
                .get(&id)
                .is_some_and(|operations| operations.contains(&operation))
        {
            return true;
        }
        current = state.parent_id;
    }
    false
}

/// Settles one committed candidate group. In particular, a create whose HEAD
/// landed before its response was lost still names the original plain local
/// capture. Prove the final selected capture from the whole candidate and
/// overlay only locally proven content/location components: the previous
/// applied base remains durable until unrelated peer actions reconcile and
/// apply. Completed evidence participates in that proof but is never
/// transitioned a second time.
async fn settle_committed_group<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    group: &[OutboxEntry],
    commit_id: CommitId,
    outcome: &mut RoundOutcome,
    recovered: &mut HashMap<ItemId, plan::RecoveredCandidateItem>,
    recovered_marks: &mut RecoveredMarks,
    recovered_commands: &mut Vec<OutboxEntry>,
) -> Result<(), PublishError> {
    let group = whole_candidate_group(ctx, group, commit_id).await?;
    // candidate_commit also records later converged/superseded bookkeeping
    // adoption. Only the immutable commit's operation list was dispatched in
    // this candidate and may reconstruct captures or the local base.
    let bundle: CandidateBundle = serde_json::from_value(
        group
            .first()
            .and_then(|entry| entry.candidate_head_json.clone())
            .ok_or(PublishError::UnsupportedFormat)?,
    )
    .map_err(|_| PublishError::UnsupportedFormat)?;
    let commit = bundle.commit_v1()?;
    if commit.commit_id != commit_id {
        return Err(PublishError::UnsupportedFormat);
    }
    let dispatched_operations: BTreeSet<OperationId> = commit.operation_ids.into_iter().collect();
    let mut observed_location_claims: HashMap<ItemId, Vec<(Option<ItemId>, String, OperationId)>> =
        HashMap::new();
    for entry in &group {
        if crate::sync::outbox::is_directory_conflict_resolution(entry) {
            continue;
        }
        let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
        let location = match &intent {
            SyncIntent::Create {
                parent_id, name, ..
            }
            | SyncIntent::Move {
                parent_id, name, ..
            }
            | SyncIntent::MoveAndContent {
                parent_id, name, ..
            } => Some((
                Some(ItemId::from_uuid(*parent_id).map_err(|_| PublishError::UnsupportedFormat)?),
                name.clone(),
                entry.operation_id,
            )),
            _ => None,
        };
        if let Some(location) = location {
            observed_location_claims
                .entry(intent.item_id())
                .or_default()
                .push(location);
        }
    }
    let mut locally_bound_versions: HashMap<ItemId, BTreeSet<VersionId>> = HashMap::new();
    let mut local_location_claims: HashMap<ItemId, Vec<(Option<ItemId>, String, OperationId)>> =
        HashMap::new();
    let mut deletion_operations: HashMap<ItemId, BTreeSet<OperationId>> = HashMap::new();
    for entry in group
        .iter()
        .filter(|entry| dispatched_operations.contains(&entry.operation_id))
    {
        let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
        let item = intent.item_id();
        if let Some(version) = locally_bound_version(entry, &intent) {
            locally_bound_versions
                .entry(item)
                .or_default()
                .insert(version);
        }
        let location = if crate::sync::outbox::is_directory_conflict_resolution(entry) {
            // Choosing a directory side enqueues a requested name; it is not
            // evidence that Explorer performed the rename. Recovery must
            // retain the actual base location and journal a guarded move.
            None
        } else {
            match &intent {
                SyncIntent::Create {
                    parent_id, name, ..
                }
                | SyncIntent::Move {
                    parent_id, name, ..
                }
                | SyncIntent::MoveAndContent {
                    parent_id, name, ..
                } => Some((
                    Some(
                        ItemId::from_uuid(*parent_id)
                            .map_err(|_| PublishError::UnsupportedFormat)?,
                    ),
                    name.clone(),
                    entry.operation_id,
                )),
                _ => None,
            }
        };
        if let Some(location) = location {
            local_location_claims
                .entry(item)
                .or_default()
                .push(location);
        }
        if matches!(intent, SyncIntent::Delete { .. }) {
            deletion_operations
                .entry(item)
                .or_default()
                .insert(entry.operation_id);
        }
    }
    let candidate = if dispatched_operations.is_empty() {
        None
    } else {
        let first = group.first().ok_or(PublishError::UnsupportedFormat)?;
        Some(Arc::new(
            committed_candidate_view(ctx, first, commit_id).await?,
        ))
    };
    let empty_plan = ReconcilePlan {
        workspace_id: ctx.workspace,
        mode: ctx.mode,
        remote_ops: Vec::new(),
        versions: Vec::new(),
        changes: Vec::new(),
        operation_ids: Vec::new(),
        local_actions: Vec::new(),
        conflicts: Vec::new(),
        aliases: Vec::new(),
        intents: Vec::new(),
    };
    let mut potential_captures: HashMap<ItemId, (OperationId, VersionId, u64)> = HashMap::new();
    let mut selected_captures: HashMap<ItemId, (OperationId, ItemId, VersionId, u64)> =
        HashMap::new();
    if let Some(candidate) = &candidate {
        for entry in group
            .iter()
            .filter(|entry| dispatched_operations.contains(&entry.operation_id))
        {
            let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
            let item = intent.item_id();
            let Some(state) = candidate.get(item).cloned() else {
                // A never-published create/delete has no catalog record. The
                // group's exact delete plus absence is its recovery proof;
                // any other missing candidate member is foreign evidence.
                if entry.object_ref.is_none() && deletion_operations.contains_key(&item) {
                    continue;
                }
                return Err(PublishError::UnsupportedFormat);
            };
            let content_proven = state.content_version_id.is_some_and(|version| {
                locally_bound_versions
                    .get(&item)
                    .is_some_and(|versions| versions.contains(&version))
            });
            let location_proven = local_location_claims.get(&item).is_some_and(|claims| {
                claims
                    .iter()
                    .any(|(parent, name, _)| state.parent_id == *parent && state.name == *name)
            });
            let observed_location = if location_proven {
                None
            } else {
                observed_location_claims
                    .get(&item)
                    .and_then(|claims| claims.last())
                    .cloned()
            };
            recovered.insert(
                item,
                plan::RecoveredCandidateItem {
                    clear_previous_subtree: state.deleted
                        && state.kind == ItemKind::Directory
                        && deletion_operations.contains_key(&item),
                    state,
                    preserve_base_content: !content_proven,
                    preserve_base_location: !location_proven,
                    observed_location,
                    observed_source: None,
                },
            );
            // Existing-file content-only edits need the same final capture
            // selection as creates: their resident bytes may already match,
            // but the placeholder identity must advance to the new version.
            if entry.object_ref.is_none() {
                continue;
            }
            let Some(content) = intent.pending_content() else {
                continue;
            };
            let version = VersionId::from_uuid(content.version_id)
                .map_err(|_| PublishError::UnsupportedFormat)?;
            if potential_captures
                .get(&item)
                .is_none_or(|(_, _, generation)| *generation <= entry.observed_generation)
            {
                potential_captures.insert(
                    item,
                    (entry.operation_id, version, entry.observed_generation),
                );
            }
        }
        // Select the physical capture owner from the actual content/location
        // component winners. A keep-both edit normally names its conflict copy;
        // equal-byte convergence and rename races require the digest and the
        // winning location operation as well, not one globally unique row.
        for (original, (operation, version, generation)) in potential_captures {
            let object = group
                .iter()
                .find(|entry| entry.operation_id == operation)
                .and_then(|entry| entry.object_ref.as_ref())
                .ok_or(PublishError::UnsupportedFormat)?;
            let location_operation = local_location_claims
                .get(&original)
                .and_then(|claims| claims.last())
                .map(|(_, _, operation)| *operation);
            let state = committed_capture_state(
                candidate,
                original,
                operation,
                location_operation,
                version,
                object.sha256,
                object.size,
            )?;
            let capture_item = state.item_id;
            if capture_item != original {
                recovered.insert(
                    capture_item,
                    plan::RecoveredCandidateItem {
                        state: state.clone(),
                        preserve_base_content: false,
                        preserve_base_location: true,
                        observed_location: None,
                        observed_source: Some((original, operation)),
                        clear_previous_subtree: false,
                    },
                );
            } else if let Some(recovered) = recovered.get_mut(&original) {
                // The physical capture proves these exact bytes even when the
                // catalog converged their identity to an equal peer version.
                recovered.preserve_base_content = false;
            }
            selected_captures.insert(original, (operation, capture_item, version, generation));
        }
        // One directory delete operation tombstones its whole subtree without
        // requiring child outbox rows. Include every covered descendant in the
        // temporary recovery base; overlaying only the parent would leave live
        // children beneath a deleted parent and fail catalog parent validation.
        for state in candidate.iter().filter(|state| {
            state.deleted
                && deletion_is_locally_proven(candidate, &deletion_operations, state.item_id)
        }) {
            recovered
                .entry(state.item_id)
                .or_insert_with(|| plan::RecoveredCandidateItem {
                    state: state.clone(),
                    preserve_base_content: false,
                    preserve_base_location: false,
                    observed_location: None,
                    observed_source: None,
                    clear_previous_subtree: false,
                });
        }
        // The final selected capture, not necessarily the original create,
        // must name the candidate's committed content. A final tombstone is
        // also valid proof when it names both that content and this group's
        // later deletion (including a covering ancestor deletion); the capture
        // then closes without materializing.
        for (_, (operation, capture_item, _, _)) in &selected_captures {
            let Some(state) = candidate.get(*capture_item) else {
                return Err(PublishError::UnsupportedFormat);
            };
            let object = group
                .iter()
                .find(|entry| entry.operation_id == *operation)
                .and_then(|entry| entry.object_ref.as_ref())
                .ok_or(PublishError::UnsupportedFormat)?;
            let content_matches = state.content_sha256 == Some(object.sha256)
                && state.content_size == Some(object.size);
            if !content_matches
                || (state.deleted
                    && !deletion_is_locally_proven(candidate, &deletion_operations, *capture_item))
            {
                return Err(PublishError::UnsupportedFormat);
            }
        }
    }
    for entry in &group {
        if entry.state == OutboxState::Complete {
            continue;
        }
        if !matches!(
            entry.state,
            OutboxState::MetadataReady
                | OutboxState::PublishUnknown
                | OutboxState::Published
                | OutboxState::LocalApplyPending
        ) {
            return Err(PublishError::UnsupportedFormat);
        }
        let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
        if crate::sync::outbox::is_directory_conflict_resolution(entry)
            || matches!(
                &intent,
                SyncIntent::Restore { .. } | SyncIntent::Resolve { .. }
            )
        {
            // HEAD committed before the runnable action rows were persisted.
            // Keep the command itself as recovery evidence: the temporary
            // base below still describes Explorer, while the committed view
            // supplies the final path, bytes and placeholder version.
            recovered_commands.push(entry.clone());
        }
        let item = intent.item_id();
        let selected = selected_captures.get(&item);
        let final_deleted = candidate.as_ref().is_some_and(|candidate| {
            candidate.get(item).is_some_and(|state| state.deleted)
                || (candidate.get(item).is_none() && deletion_operations.contains_key(&item))
        });
        if let Some(candidate) = &candidate
            && !final_deleted
            && let Some((operation, capture_item, _, _)) = selected
            && *operation == entry.operation_id
        {
            let relocated = recovered
                .get(capture_item)
                .is_some_and(|recovered| recovered.preserve_base_location);
            if !relocated
                && matches!(
                    entry.state,
                    OutboxState::MetadataReady | OutboxState::PublishUnknown
                )
            {
                mark_capture_in_sync(ctx, entry, *capture_item, &empty_plan, candidate, &[])
                    .await?;
            }
            // A peer/conflict rename must run before a deferred conversion
            // changes the USN. Captures already converted against the candidate
            // still need this durable receipt if a descendant selected another
            // equal-byte version or deleted the item before this recovery.
            recovered_marks.insert(
                entry.operation_id,
                RecoveredMark {
                    entry: entry.clone(),
                    item: *capture_item,
                    candidate: candidate.clone(),
                    deferred_conversion: relocated,
                },
            );
        }
        mark_published_locally(ctx, entry, outcome, Some(commit_id)).await?;
        if intent.pending_content().is_some()
            && (final_deleted
                || selected.is_some_and(|(operation, _, _, _)| *operation != entry.operation_id))
        {
            // Older captures, and every capture superseded by the proven final
            // deletion, close as bookkeeping without scheduling more work or
            // materializing content that no longer exists locally.
            apply::complete_publication(ctx.state, ctx.connection, entry.operation_id).await?;
        }
        #[cfg(test)]
        tests::after_recovery_entry(entry.operation_id)?;
    }
    Ok(())
}

/// Moves a committed entry to local application (Published -> LocalApplyPending).
async fn mark_published_locally<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
    outcome: &mut RoundOutcome,
    commit_id: Option<CommitId>,
) -> Result<(), PublishError> {
    if let Some(commit_id) = commit_id
        && ctx
            .state
            .commit(ctx.connection, commit_id)
            .await?
            .is_some_and(|record| record.status == CommitStatus::Candidate)
    {
        ctx.state
            .set_commit_status(ctx.connection, commit_id, CommitStatus::Committed)
            .await?;
        ctx.state
            .set_baseline(ctx.connection, BaselineKind::Published, Some(commit_id))
            .await?;
    }
    if entry.state == OutboxState::MetadataReady || entry.state == OutboxState::PublishUnknown {
        ctx.state
            .transition_outbox(
                ctx.connection,
                entry.operation_id,
                OutboxTransition::Published,
            )
            .await?;
    }
    if entry.state != OutboxState::LocalApplyPending {
        ctx.state
            .transition_outbox(
                ctx.connection,
                entry.operation_id,
                OutboxTransition::LocalApplyPending,
            )
            .await?;
    }
    outcome.published_operations.push(entry.operation_id);
    Ok(())
}

/// Parks entries in `PublishUnknown` so their candidate evidence can be
/// legally replaced after re-reconciliation (the only re-base path that keeps
/// a bound payload bound and never overwrites an immutable commit).
async fn park_for_rebase<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entries: &[OutboxEntry],
    retry_class: RetryClass,
    next_attempt_at_ms: Option<u64>,
) -> Result<(), PublishError> {
    for entry in entries {
        if entry.state == OutboxState::MetadataReady {
            ctx.state
                .transition_outbox(
                    ctx.connection,
                    entry.operation_id,
                    OutboxTransition::PublishUnknown {
                        retry_class,
                        next_attempt_at_ms,
                    },
                )
                .await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Candidate construction
// ---------------------------------------------------------------------------

/// Resolves the catalog root of a committed head by reading its commit
/// record. The `HEAD` names the commit; the commit names the catalog. The
/// commit body must prove the head's identity and this connection's
/// workspace: a body naming a different commit or a foreign workspace is
/// never this head's namespace.
pub async fn catalog_root_of<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    head: &RemoteHead,
) -> Result<CatalogRoot, PublishError> {
    Ok(CatalogRoot::from_digest(
        verified_commit(ctx, head).await?.catalog_root,
    ))
}

/// Reads and verifies the commit record named by a committed head.
async fn verified_commit<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    head: &RemoteHead,
) -> Result<CommitV1, PublishError> {
    let record = hfdrive_publication::MetadataRecord::Commit(head.head.commit_id);
    let body = ctx.remote.read_metadata(record, ctx.cancel).await?;
    let commit = format::from_commit_bytes(&body).map_err(|_| PublishError::UnsupportedFormat)?;
    if commit.commit_id != head.head.commit_id || commit.workspace_id != ctx.workspace {
        return Err(PublishError::UnsupportedFormat);
    }
    Ok(commit)
}

fn candidate_catalog_error(
    error: hfdrive_core::catalog::CatalogError<RemoteError>,
) -> PublishError {
    match error {
        hfdrive_core::catalog::CatalogError::Storage(RemoteError::Cancelled) => {
            PublishError::Plan(PlanError::Remote(RemoteError::Cancelled))
        }
        other => PublishError::Plan(PlanError::Rejected(other.to_string())),
    }
}

/// Applies one batch to the copy-on-write catalog and assembles the candidate
/// records. All identifiers are fresh; the caller persists them before any
/// external effect.
pub async fn build_candidate<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    head: &RemoteHead,
    remote_ops: &[hfdrive_core::reconcile::RemoteOp],
    changes: &[format::ItemChange],
    planned: &ReconcilePlan,
) -> Result<(PublicationCandidate, CandidateBundle), PublishError> {
    let catalog_root = catalog_root_of(ctx, head).await?;
    let mut pages = plan::RemotePages::new(ctx.remote, ctx.cancel);
    let mut writer = CatalogWriter::new(&mut pages, catalog_root);
    for op in remote_ops {
        if op.is_tombstone() {
            writer
                .tombstone_item(&op.record)
                .await
                .map_err(candidate_catalog_error)?;
        } else {
            writer
                .insert_item(&op.record)
                .await
                .map_err(candidate_catalog_error)?;
        }
    }
    let publish_set = writer.commit().map_err(candidate_catalog_error)?;

    // Version records for exactly this batch's content bindings.
    let batch_versions: BTreeSet<VersionId> = remote_ops
        .iter()
        .filter_map(|op| op.record.content_version_id)
        .collect();
    let mut versions = Vec::new();
    let mut payloads = Vec::new();
    for planned_version in &planned.versions {
        if !batch_versions.contains(&planned_version.version_id) {
            continue;
        }
        versions.push(version_record(
            ctx.workspace,
            planned_version.version_id,
            &planned_version.object,
            &planned_version.display,
        ));
        payloads.push(planned_version.object.clone());
    }

    let operation_ids: Vec<OperationId> = {
        let mut ids = BTreeSet::new();
        for op in remote_ops {
            ids.insert(op.record.item_revision);
            ids.insert(op.record.content_operation);
            ids.insert(op.record.location_operation);
            if let Some(deletion) = op.record.deletion_operation {
                ids.insert(deletion);
            }
        }
        ids.into_iter().collect()
    };
    let commit_id = CommitId::new();
    let generation = GenerationId::new();
    let commit = CommitV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: ctx.workspace,
        commit_id,
        parent_commit_id: Some(head.head.commit_id),
        catalog_root: publish_set.root.digest(),
        operation_ids,
        changes: changes.to_vec(),
        device_id: ctx.device_id,
        created_at: crate::sync::outbox::display_timestamp(now_100ns()),
    };
    let head_v1 = HeadV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: ctx.workspace,
        root_item_id: ctx.root_item_id,
        commit_id,
        generation,
        required_features: format::required_features(),
    };
    let bundle = CandidateBundle {
        head: to_json(&head_v1)?,
        commit: to_json(&commit)?,
        versions: versions
            .iter()
            .map(to_json)
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok((
        PublicationCandidate {
            head: head_v1,
            commit,
            versions,
            catalog: publish_set,
            payloads,
        },
        bundle,
    ))
}

/// Persists the candidate independently of outbox membership before the HEAD
/// dispatch. The row is only Candidate evidence; it becomes Committed solely
/// through a successful publication or HEAD/ancestry resolution.
async fn persist_candidate_identity<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    candidate: &PublicationCandidate,
) -> Result<(), PublishError> {
    let commit = &candidate.commit;
    if let Some(existing) = ctx.state.commit(ctx.connection, commit.commit_id).await? {
        if existing.parent_id != commit.parent_commit_id
            || existing.catalog_root != Some(commit.catalog_root)
            || existing.operation_ids != commit.operation_ids
        {
            return Err(PublishError::UnsupportedFormat);
        }
        return Ok(());
    }
    ctx.state
        .record_commit(CommitRecord {
            connection_id: ctx.connection,
            commit_id: commit.commit_id,
            parent_id: commit.parent_commit_id,
            catalog_root: Some(commit.catalog_root),
            operation_ids: commit.operation_ids.clone(),
            status: CommitStatus::Candidate,
        })
        .await?;
    Ok(())
}

/// Settles the pre-dispatched Candidate row, or supplies the same committed
/// record for direct post-commit callers that predate the dispatch boundary.
async fn record_committed_candidate<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    head: &RemoteHead,
    batch: &hfdrive_core::reconcile::CommitBatch,
    commit_id: CommitId,
) -> Result<(), PublishError> {
    if let Some(existing) = ctx.state.commit(ctx.connection, commit_id).await? {
        if existing.parent_id != Some(head.head.commit_id)
            || existing.operation_ids != batch.operation_ids
        {
            return Err(PublishError::UnsupportedFormat);
        }
        if existing.status == CommitStatus::Candidate {
            ctx.state
                .set_commit_status(ctx.connection, commit_id, CommitStatus::Committed)
                .await?;
        }
        return Ok(());
    }
    ctx.state
        .record_commit(CommitRecord {
            connection_id: ctx.connection,
            commit_id,
            parent_id: Some(head.head.commit_id),
            catalog_root: None,
            operation_ids: batch.operation_ids.clone(),
            status: CommitStatus::Committed,
        })
        .await?;
    Ok(())
}

fn version_record(
    workspace: WorkspaceId,
    version_id: VersionId,
    object: &ObjectRef,
    display: &DisplayMetadata,
) -> VersionV1 {
    VersionV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        version_id,
        object_key: object.key,
        size: object.size,
        sha256: object.sha256,
        xet_file_id: Some(object.xet_file_id.clone()),
        display: display.clone(),
    }
}

// ---------------------------------------------------------------------------
// Bookkeeping closure (converged/superseded intents)
// ---------------------------------------------------------------------------

/// Installs the verified complete remote namespace of an unchanged head as
/// the cached sealed base once its durable [`advance_base`] seal succeeded:
/// the caller sealed `common_bases` at exactly `key.commit`, so that verified
/// view **is** the sealed namespace and the next unchanged round reuses it
/// without rereading a sealed row or version. A refused seal
/// ([`PlanError::Rejected`]) is no cache acceleration, never a round failure:
/// the durable rows remain the base source and a later round simply reloads
/// them. Publication is never sealed here: after a `HEAD` write the committed
/// namespace is not the observed one and its base must be rebuilt from the
/// sealed rows.
async fn seal_unchanged_base<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    key: RemoteViewKey,
    sealed_commit: CommitId,
    verified: &Arc<CatalogView>,
) -> Result<(), PublishError> {
    match ctx.plan_cache.seal_base(key, sealed_commit, verified).await {
        Ok(()) | Err(PlanError::Rejected(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn core_action_proves_current(
    action: &hfdrive_core::reconcile::LocalAction,
    current: &hfdrive_core::reconcile::ItemState,
    item: ItemId,
) -> bool {
    action.item_id == item
        && if current.deleted {
            action.action == hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder
        } else {
            matches!(
                action.action,
                hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder
                    | hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder
            ) && action
                .target
                .as_ref()
                .and_then(|target| target.content_version_id)
                == current.content_version_id
        }
}

fn applied_action_proves_current(
    action: &LocalAction,
    current: &hfdrive_core::reconcile::ItemState,
    item: ItemId,
) -> bool {
    matches!(
        action.state,
        LocalActionState::Applied | LocalActionState::Recovered
    ) && action.item_id == Some(item)
        && if current.deleted {
            action.kind == StateActionKind::DeletePlaceholder
        } else {
            matches!(
                action.kind,
                StateActionKind::CreatePlaceholder | StateActionKind::UpdatePlaceholder
            ) && action.new_version == current.content_version_id
        }
}

/// Gives recovered descendant transitions stable IDs so a reopen can query
/// exactly their durable rows rather than scanning unrelated Applied history.
fn stabilize_recovered_action_ids<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planned: &mut ReconcilePlan,
    committed: &CatalogView,
    recovered_marks: &RecoveredMarks,
) -> Result<(), PublishError> {
    for mark in recovered_marks.values() {
        let Some(current) = committed.get(mark.item) else {
            continue;
        };
        for action in planned.local_actions.iter_mut().filter(|action| {
            core_action_proves_current(action, current, mark.item)
                || (action.item_id == mark.item
                    && action.action == hfdrive_core::reconcile::LocalActionKind::Rename
                    && action
                        .target
                        .as_ref()
                        .is_some_and(|target| versioned_state_equal(target, current)))
        }) {
            let kind = match action.action {
                hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder => b"create",
                hfdrive_core::reconcile::LocalActionKind::Rename => b"rename",
                hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder => b"update",
                hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder => b"delete",
                _ => continue,
            };
            let version = current
                .content_version_id
                .map(|version| version.as_bytes().to_vec())
                .unwrap_or_default();
            action.action_id = ActionId::from_uuid(uuid::Uuid::new_v5(
                ctx.workspace.as_uuid(),
                &[
                    mark.entry.operation_id.as_bytes().as_slice(),
                    mark.item.as_bytes().as_slice(),
                    kind,
                    version.as_slice(),
                ]
                .concat(),
            ))
            .map_err(|_| PublishError::UnsupportedFormat)?;
        }
    }
    Ok(())
}

async fn applied_descendant_proof<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planned: &ReconcilePlan,
    current: &hfdrive_core::reconcile::ItemState,
    item: ItemId,
) -> Result<bool, PublishError> {
    let Some(action) = planned
        .local_actions
        .iter()
        .find(|action| core_action_proves_current(action, current, item))
    else {
        return Ok(false);
    };
    let action_id = if action.action == hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder
        && let Some(rename) = planned.local_actions.iter().find(|rename| {
            rename.item_id == item
                && rename.action == hfdrive_core::reconcile::LocalActionKind::Rename
                && rename.target.as_ref().is_some_and(|rename_target| {
                    action.target.as_ref().is_some_and(|target| {
                        rename_target.parent_id == target.parent_id
                            && rename_target.name == target.name
                    })
                })
        }) {
        plan::post_rename_update_id(rename.action_id)?
    } else {
        action.action_id
    };
    #[cfg(test)]
    tests::note_action_proof_query();
    Ok(ctx
        .state
        .local_action(ctx.connection, action_id)
        .await?
        .is_some_and(|row| applied_action_proves_current(&row, current, item)))
}

/// Seals the successfully materialized namespace while preserving every
/// unresolved replacement's previous base record (or absence). In particular,
/// a first-attach parent directory is available to the next plan even when its
/// child occupant still needs a separate local creation.
async fn advance_base_with_requeued<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    commit_id: CommitId,
    committed_ops: &[hfdrive_core::reconcile::RemoteOp],
    planned: &PlannedRound,
    committed: &CatalogView,
) -> Result<(), PublishError> {
    let mut retain_base = planned.retain_base.clone();
    let mut parents: HashMap<ItemId, Option<ItemId>> = committed
        .iter()
        .map(|item| (item.item_id, item.parent_id))
        .collect();
    let mut kinds: HashMap<ItemId, ItemKind> = committed
        .iter()
        .map(|item| (item.item_id, item.kind))
        .collect();
    // Batch operations replace, rather than append to, the committed parent
    // assignment. A child moved out of an unresolved directory must not be
    // retained beneath that directory's old ancestry.
    for op in committed_ops {
        parents.insert(op.record.item_id, op.record.parent_id);
        kinds.insert(op.record.item_id, op.record.kind);
    }
    let mut children: HashMap<ItemId, Vec<ItemId>> = HashMap::new();
    for (item, parent) in parents {
        if let Some(parent) = parent {
            children.entry(parent).or_default().push(item);
        }
    }
    for action in ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Requeued))
        .await?
    {
        let operation = OperationId::from_uuid(*action.action_id.as_uuid())
            .map_err(|_| PublishError::UnsupportedFormat)?;
        let unresolved = ctx
            .state
            .outbox_entry(ctx.connection, operation)
            .await?
            .is_none_or(|entry| entry.state != OutboxState::Complete);
        if unresolved {
            let Some(item) = action.item_id else {
                return Ok(());
            };
            retain_base.insert(item);
            // A deferred directory's descendants must make the same base
            // transition as the directory: retaining a child while removing
            // its parent would make the next CatalogView reject the ancestry.
            if action.kind == StateActionKind::CreatePlaceholder
                && kinds
                    .get(&item)
                    .is_some_and(|kind| *kind == ItemKind::Directory)
            {
                let mut pending = vec![item];
                while let Some(parent) = pending.pop() {
                    if let Some(descendants) = children.get(&parent) {
                        for descendant in descendants {
                            if retain_base.insert(*descendant) {
                                pending.push(*descendant);
                            }
                        }
                    }
                }
            }
        }
    }
    let retained = PlannedRound {
        plan: planned.plan.clone(),
        outcomes: planned.outcomes.clone(),
        retain_base,
    };
    advance_base(ctx, commit_id, committed_ops, &retained, committed).await?;
    ctx.state
        .set_baseline(ctx.connection, BaselineKind::Applied, Some(commit_id))
        .await?;
    Ok(())
}

async fn finish_remote_application<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entries: &[OutboxEntry],
    planned: &PlannedRound,
    committed: &Arc<CatalogView>,
    key: RemoteViewKey,
    head: &RemoteHead,
    outcome: &mut RoundOutcome,
    recovered_marks: &RecoveredMarks,
) -> Result<(), PublishError> {
    let actions = execute_pending_actions(ctx).await?;
    outcome.applied_local_actions = actions.applied;
    // A recovered edit may have a peer rename in the same candidate. Convert
    // only after that guarded rename: the conversion itself changes USN, and
    // the rename journal's applied target plus a coherent digest rebinds the
    // strict guard without rejecting the peer move or hydrating old identity.
    // If a descendant HEAD changed the content version, its exact applied
    // transition is the retirement proof. Equal bytes under a newer immutable
    // version need no content action: verify the live capture against that
    // selected version and convert its identity before retiring the old one.
    for mark in recovered_marks.values() {
        let candidate_state = mark
            .candidate
            .get(mark.item)
            .ok_or(PublishError::UnsupportedFormat)?;
        let current_state = committed
            .get(mark.item)
            .ok_or(PublishError::UnsupportedFormat)?;
        if !mark.deferred_conversion && versioned_state_equal(current_state, candidate_state) {
            continue;
        }
        if !current_state.deleted && current_state.content_equal(candidate_state) {
            let identity_changed =
                current_state.content_version_id != candidate_state.content_version_id;
            mark_capture_in_sync(ctx, &mark.entry, mark.item, &planned.plan, committed, &[])
                .await?;
            if identity_changed {
                // The selected-version guard above is the identity-only apply
                // for B->C->B: no content action exists, but the obsolete
                // capture is now proven and must not remain pending forever.
                apply::complete_publication(ctx.state, ctx.connection, mark.entry.operation_id)
                    .await?;
            }
            continue;
        }
        if !applied_descendant_proof(ctx, &planned.plan, current_state, mark.item).await? {
            return Err(PublishError::LocalApply(
                "the newer committed content has not been applied; the obsolete capture remains pending",
            ));
        }
        apply::complete_publication(ctx.state, ctx.connection, mark.entry.operation_id).await?;
    }
    require_namespace_application(ctx).await?;
    close_bookkeeping(ctx, entries, planned, head, outcome).await?;
    if actions.requeued != 0
        && !requeued_intents_settled_or_retained(ctx, &planned.retain_base).await?
    {
        // A remote-only refusal with no successful materialization has no
        // newly applied namespace to seal. Keep the previous applied commit
        // and common base until the replacement is published; sealing the
        // remote view here would adopt the very rename/delete that the local
        // guard refused. Partial first-attach application is different: its
        // successful members may seal while unresolved items retain their
        // previous records.
        if actions.applied != 0 {
            advance_base_with_requeued(ctx, head.head.commit_id, &[], planned, committed).await?;
        }
        return Ok(());
    }
    // Nothing was published in this round: the actual committed view is the
    // whole post-round namespace except items explicitly retained at their
    // previous local base.
    advance_base(ctx, head.head.commit_id, &[], planned, committed).await?;
    ctx.state
        .set_baseline(
            ctx.connection,
            BaselineKind::Applied,
            Some(head.head.commit_id),
        )
        .await?;
    if planned.retain_base.is_empty() {
        seal_unchanged_base(ctx, key, head.head.commit_id, committed).await?;
    }
    Ok(())
}

async fn require_namespace_application<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
) -> Result<(), PublishError> {
    let requeued = ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Requeued))
        .await?;
    let deferred_paths = deferred_create_paths(ctx, &requeued).await?;
    if ctx
        .state
        .pending_local_actions(ctx.connection)
        .await?
        .iter()
        .any(|action| {
            !deferred_action(action, &deferred_paths)
                && action.state != LocalActionState::Requeued
                && matches!(
                    action.kind,
                    StateActionKind::Other
                        | StateActionKind::CreatePlaceholder
                        | StateActionKind::Rename
                        | StateActionKind::UpdatePlaceholder
                        | StateActionKind::DeletePlaceholder
                )
        })
    {
        return Err(PublishError::LocalApply(
            "the committed namespace still has guarded local changes pending",
        ));
    }
    Ok(())
}

async fn close_bookkeeping<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entries: &[OutboxEntry],
    planned: &PlannedRound,
    head: &RemoteHead,
    outcome: &mut RoundOutcome,
) -> Result<(), PublishError> {
    for entry in entries {
        let Some((_, kind)) = planned
            .outcomes
            .iter()
            .find(|(operation, _)| *operation == entry.operation_id)
        else {
            continue;
        };
        match kind {
            plan::IntentOutcomeKind::Converged | plan::IntentOutcomeKind::Superseded => {
                // Legal closure chain: the current committed head IS the
                // evidence that satisfies this intent, so the entry adopts it
                // as its candidate evidence and closes through the ordinary
                // generation-guarded completion.
                let evidence = head_evidence(ctx, head).await?;
                ctx.state
                    .transition_outbox(
                        ctx.connection,
                        entry.operation_id,
                        OutboxTransition::MetadataReady {
                            candidate_commit: head.head.commit_id,
                            candidate_head_json: evidence,
                            expected_etag: head
                                .etag
                                .as_ref()
                                .map(|etag| etag.as_str().to_owned())
                                .unwrap_or_default(),
                        },
                    )
                    .await?;
                ctx.state
                    .transition_outbox(
                        ctx.connection,
                        entry.operation_id,
                        OutboxTransition::Published,
                    )
                    .await?;
                ctx.state
                    .transition_outbox(
                        ctx.connection,
                        entry.operation_id,
                        OutboxTransition::LocalApplyPending,
                    )
                    .await?;
                apply::complete_publication(ctx.state, ctx.connection, entry.operation_id).await?;
                outcome.converged_operations.push(entry.operation_id);
            }
            plan::IntentOutcomeKind::Conflicted => {
                outcome.conflicted_operations.push(entry.operation_id)
            }
            plan::IntentOutcomeKind::Deferred => {
                outcome.deferred_operations.push(entry.operation_id)
            }
            plan::IntentOutcomeKind::Published => {}
        }
    }
    Ok(())
}

/// The identity evidence bundle of the current committed head, used when a
/// converged/superseded intent adopts the committed state as its outcome.
/// The commit body must name the head's commit and this connection's
/// workspace, so the adopted evidence is exactly the committed state.
async fn head_evidence<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    head: &RemoteHead,
) -> Result<serde_json::Value, PublishError> {
    let commit = verified_commit(ctx, head).await?;
    let bundle = CandidateBundle {
        head: to_json(&head.head)?,
        commit: to_json(&commit)?,
        versions: Vec::new(),
    };
    to_json(&bundle)
}

// ---------------------------------------------------------------------------
// Post-commit work
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn finish_commit<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    round_entries: &[OutboxEntry],
    planned: &PlannedRound,
    committed: &CatalogView,
    head: &RemoteHead,
    batch: &hfdrive_core::reconcile::CommitBatch,
    commit_id: CommitId,
    outcome: &mut RoundOutcome,
) -> Result<(), PublishError> {
    record_committed_candidate(ctx, head, batch, commit_id).await?;
    ctx.state
        .set_baseline(ctx.connection, BaselineKind::Published, Some(commit_id))
        .await?;

    // Guarded local application of the journaled plan actions.
    let actions = execute_pending_actions(ctx).await?;
    outcome.applied_local_actions = actions.applied;
    require_namespace_application(ctx).await?;

    // Mark locally published content in-sync (guarded), then close entries.
    for entry in round_entries {
        if let Err(error) =
            mark_entry_in_sync(ctx, entry, &planned.plan, committed, &batch.remote_ops).await
        {
            // A guarded local-apply failure at this owned site, recorded
            // before it aborts the round (the transitions below would clear
            // errors; they have not run yet, so this is the newest failure).
            ctx.record_outbox_failure(entry.operation_id, &error).await;
            return Err(error);
        }
        ctx.state
            .transition_outbox(
                ctx.connection,
                entry.operation_id,
                OutboxTransition::Published,
            )
            .await?;
        ctx.state
            .transition_outbox(
                ctx.connection,
                entry.operation_id,
                OutboxTransition::LocalApplyPending,
            )
            .await?;
        if let Err(error) =
            apply::complete_publication(ctx.state, ctx.connection, entry.operation_id).await
        {
            // The local-apply/close failure is recorded after the transitions
            // above (which cleared stale errors), so it is the newest one.
            ctx.record_outbox_error(
                entry.operation_id,
                crate::sync::work_errors::codes::LOCAL_APPLY_FAILED,
                &format!(
                    "closing the published work failed: {}",
                    crate::sync::work_errors::state_code(&error)
                ),
            )
            .await;
            return Err(PublishError::State(error));
        }
        outcome.published_operations.push(entry.operation_id);
    }
    outcome.committed.push(commit_id);
    if actions.requeued != 0
        && !requeued_intents_settled_or_retained(ctx, &planned.retain_base).await?
    {
        advance_base_with_requeued(ctx, commit_id, &batch.remote_ops, planned, committed).await?;
        return Ok(());
    }

    // Advance the remembered base and the durable item registry to exactly
    // the committed batch's namespace (later batches re-plan afterwards).
    advance_base(ctx, commit_id, &batch.remote_ops, planned, committed).await?;
    ctx.state
        .set_baseline(ctx.connection, BaselineKind::Applied, Some(commit_id))
        .await?;
    Ok(())
}

/// Remembers the new common base and refreshes the durable item registry.
///
/// The namespace is the **actual committed view** overlaid with **only the
/// remote operations that were actually committed** — one commit batch's
/// ops, never the later batches that re-plan in a later round and never the
/// complete planning overlay (a later batch's ordinary deltas are sealed only
/// with their own later commit). A remote-only round (or any round without a
/// publication) overlays nothing and adopts the committed view as-is. Items
/// in `retain_base` are the explicit exception: their previous record or
/// absence survives until the unresolved replacement or peer action applies.
///
/// Registry rows carry the payload identity and display metadata of their
/// bound version: this round's planned version metadata for newly published
/// content, otherwise the committed view's content facts and the registry's
/// last known `modified_at`. A remote-only or unchanged version keeps its
/// metadata across the base advance — a known remote file is never rewritten
/// as an unknown zero-length payload.
async fn advance_base<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    commit_id: CommitId,
    committed_ops: &[hfdrive_core::reconcile::RemoteOp],
    planned: &PlannedRound,
    committed: &CatalogView,
) -> Result<(), PublishError> {
    // Post-round namespace = the actual committed view overlaid with this
    // commit's records (local publications).
    let mut namespace: HashMap<ItemId, ItemRecord> = HashMap::new();
    for item in committed.iter() {
        namespace.insert(item.item_id, item.to_record());
    }
    for op in committed_ops {
        namespace.insert(op.record.item_id, op.record.clone());
    }
    if !planned.retain_base.is_empty() {
        let previous_commit = ctx.state.baseline(ctx.connection).await?.applied_commit;
        let previous_rows = match previous_commit {
            Some(commit) => ctx.state.list_common_bases(ctx.connection, commit).await?,
            None => Vec::new(),
        };
        let previous: HashMap<ItemId, &hfdrive_state::CommonBaseRecord> =
            previous_rows.iter().map(|row| (row.item_id, row)).collect();
        for item in &planned.retain_base {
            if let Some(row) = previous.get(item) {
                let mut record = format::from_item_record_bytes(row.item_json.as_bytes())
                    .map_err(|_| PublishError::UnsupportedFormat)?;
                if let Some(committed) = committed_ops
                    .iter()
                    .rev()
                    .find(|op| op.record.item_id == *item && !op.record.deleted)
                {
                    // The local move itself may already be committed while
                    // its peer-content action was deferred by an ancestor.
                    // Retain the old content at that committed local location,
                    // not at a stale path the user has already left.
                    record.parent_id = committed.record.parent_id;
                    record.name = committed.record.name.clone();
                    record.item_revision = committed.record.item_revision;
                    record.location_operation = committed.record.location_operation;
                }
                namespace.insert(*item, record);
            } else {
                namespace.remove(item);
            }
        }
    }
    let records: Vec<ItemRecord> = namespace.into_values().collect();
    record_common_bases(ctx.state, ctx.connection, commit_id, &records).await?;
    // The registry's last known display metadata is read once for the whole
    // refresh (one listing, never one lookup per item): a remote-only or
    // unchanged version keeps the `modified_at` its row already proved.
    let prior_rows = ctx.state.list_all_items(ctx.connection, true).await?;
    let prior: HashMap<ItemId, &hfdrive_state::ItemRecord> =
        prior_rows.iter().map(|row| (row.item_id, row)).collect();
    // One worker command and one transaction for the whole registry refresh:
    // every record lands or none does, and no other command can interleave
    // with the batch. The per-row write flags are a diagnostic only — success
    // is the completed batch command, never a per-row flag (an identical row
    // reports `false` and is not rewritten).
    let registry: Vec<hfdrive_state::ItemRecord> = records
        .iter()
        .map(|record| {
            // Newly published content carries its planned version metadata.
            let planned_version = planned
                .plan
                .versions
                .iter()
                .find(|version| Some(version.version_id) == record.content_version_id);
            let (digest, size, modified_at) = match planned_version {
                Some(version) => (
                    Some(version.object.sha256),
                    Some(version.object.size),
                    Some(version.display.modified_at.clone()),
                ),
                // A remote-only or unchanged version keeps the content facts
                // the remote view proved and the display metadata the registry
                // already bound to that exact version. A known remote file is
                // never re-defaulted to an unknown zero-length payload by a
                // base advance, and no digest is borrowed from another version.
                None => {
                    let remote_state = committed
                        .get(record.item_id)
                        .filter(|state| state.content_version_id == record.content_version_id);
                    let prior_row = prior
                        .get(&record.item_id)
                        .copied()
                        .filter(|row| row.content_version_id == record.content_version_id);
                    let (digest, size) = match remote_state {
                        Some(state) => (state.content_sha256, state.content_size),
                        None => prior_row.map(registry_digest).unwrap_or((None, None)),
                    };
                    let modified_at = prior_row.and_then(|row| {
                        row.metadata_json
                            .get("modified_at")?
                            .as_str()
                            .map(str::to_owned)
                    });
                    (digest, size, modified_at)
                }
            };
            let mut row = registry_item(ctx.connection, record, digest, size, modified_at);
            if let Some(file_id) = prior
                .get(&record.item_id)
                .and_then(|row| row.metadata_json.get("file_id").cloned())
            {
                row.metadata_json["file_id"] = file_id;
            }
            row
        })
        .collect();
    let written = ctx.state.upsert_items(registry).await?;
    debug_assert_eq!(
        written.len(),
        records.len(),
        "one flag is reported per requested record"
    );
    ctx.state
        .set_baseline(ctx.connection, BaselineKind::Observed, Some(commit_id))
        .await?;
    Ok(())
}

/// Marks a locally published file in-sync only when the live file is still
/// exactly the captured generation. A newer local edit stays dirty and
/// publishes on its own; superseded uploads never clear newer edits.
/// An applied rename's journal supplies the target, not the still-old registry.
/// Its changed USN is rebound only after a coherent digest check of those bytes.
async fn mark_entry_in_sync<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
    planned: &ReconcilePlan,
    committed: &CatalogView,
    committed_ops: &[hfdrive_core::reconcile::RemoteOp],
) -> Result<(), PublishError> {
    let item = parse_intent(entry)
        .map_err(|_| PublishError::UnsupportedFormat)?
        .item_id();
    mark_capture_in_sync(ctx, entry, item, planned, committed, committed_ops).await
}

/// Proves the crash window after `CfConvertToPlaceholder`/`CfUpdatePlaceholder`
/// succeeded but before its new USN reached the observation cursor. The old
/// capture's USN must mismatch in that state. The selected HFDR identity, the
/// original NTFS object and a coherent digest of the exact published bytes are
/// the replacement proof; every other capture guard remains unchanged.
async fn completed_conversion_usn<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    path: &std::path::Path,
    identity: &hfdrive_windows::cfapi::identity::PlaceholderIdentity,
    evidence: &CaptureEvidence,
    object: &ObjectRef,
) -> Result<Option<i64>, PublishError> {
    let read_identity = hfdrive_windows::cfapi::read_placeholder_identity;
    #[cfg(test)]
    let read_identity = tests::identity_reader(read_identity);
    let converted = read_identity(path, Some(ctx.workspace)).map_err(|_| {
        PublishError::LocalApply("the converted publication identity could not be read")
    })?;
    if converted.as_ref() != Some(identity) {
        return Ok(None);
    }
    let target = path.to_path_buf();
    let (live, digest, size) = tokio::task::spawn_blocking(move || {
        hfdrive_windows::filesystem::snapshot::read_hashed_coherent(&target)
    })
    .await
    .map_err(|_| PublishError::LocalApply("the converted publication proof was interrupted"))?
    .map_err(|_| PublishError::LocalApply("the converted publication could not be verified"))?;
    if live.identity.volume_serial_number != evidence.volume_serial_number
        || live.identity.file_id != evidence.file_id
        || live.last_write_time_100ns != evidence.last_write_time_100ns
        || size != evidence.size
        || size != object.size
        || digest != *object.sha256.as_bytes()
    {
        return Ok(None);
    }
    Ok(live.usn)
}

/// Marks the committed item that owns the capture. For a losing content edit
/// this is the conflict copy, while the original item's observation still
/// supplies the local generation guard.
async fn mark_capture_in_sync<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
    item_id: ItemId,
    planned: &ReconcilePlan,
    committed: &CatalogView,
    committed_ops: &[hfdrive_core::reconcile::RemoteOp],
) -> Result<(), PublishError> {
    let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
    let observation_item = intent.item_id();
    let final_deleted = committed_ops
        .iter()
        .rev()
        .find(|op| op.record.item_id == item_id)
        .map(|op| op.record.deleted)
        .or_else(|| committed.get(item_id).map(|state| state.deleted))
        .unwrap_or(false);
    if !intent.has_content() || entry.object_ref.is_none() || final_deleted {
        // A deletion needs no local content conversion, and an older
        // uncaptured generation has no capture evidence to mark. Both close
        // only as bookkeeping for their proven superseding outcome.
        return Ok(());
    }
    let journal = load_journal(ctx.state, ctx.connection, entry.operation_id).await?;
    let mut evidence = journal.capture.ok_or(PublishError::LocalApply(
        "the published payload lacks capture evidence",
    ))?;
    let mut applied_target = None;
    for action in &planned.local_actions {
        if action.item_id != item_id
            || action.action != hfdrive_core::reconcile::LocalActionKind::Rename
        {
            continue;
        }
        let row = ctx
            .state
            .local_action(ctx.connection, action.action_id)
            .await?
            .ok_or(PublishError::LocalApply(
                "the published rename lacks its action journal",
            ))?;
        if matches!(
            row.state,
            LocalActionState::Applied | LocalActionState::Recovered
        ) {
            applied_target = Some(row.target_path.ok_or(PublishError::LocalApply(
                "the applied rename lacks its target path",
            ))?);
        }
    }
    let renamed = applied_target.is_some();
    let path = match applied_target {
        Some(path) => path,
        None => match &intent {
            SyncIntent::Create {
                parent_id, name, ..
            }
            | SyncIntent::MoveAndContent {
                parent_id, name, ..
            } => {
                let parent =
                    ItemId::from_uuid(*parent_id).map_err(|_| PublishError::UnsupportedFormat)?;
                item_path(ctx, parent)
                    .await
                    .ok_or(PublishError::LocalApply(
                        "the published target parent is unknown",
                    ))?
                    .join(name)
            }
            _ => item_path(ctx, item_id)
                .await
                .ok_or(PublishError::LocalApply(
                    "the published source path is unknown",
                ))?,
        },
    };
    let observation = ctx
        .state
        .observation(ctx.connection, observation_item)
        .await?;
    let generation = observation
        .map(|o| o.generation)
        .unwrap_or(entry.observed_generation);
    if generation != entry.observed_generation {
        return Ok(());
    }
    if renamed {
        // A rename changes the USN. Same identity/size/mtime alone cannot prove
        // that no edit happened afterwards; re-read coherently before rebinding
        // the strict in-sync guard to the target's new USN.
        let target = ctx.root.join(&path);
        let (live, digest, size) = tokio::task::spawn_blocking(move || {
            hfdrive_windows::filesystem::snapshot::read_hashed_coherent(&target)
        })
        .await
        .map_err(|_| PublishError::LocalApply("the renamed publication proof was interrupted"))?
        .map_err(|_| PublishError::LocalApply("the renamed publication could not be verified"))?;
        let object = entry
            .object_ref
            .as_ref()
            .ok_or(PublishError::UnsupportedFormat)?;
        if live.identity.volume_serial_number != evidence.volume_serial_number
            || live.identity.file_id != evidence.file_id
            || size != evidence.size
            || size != object.size
            || digest != *object.sha256.as_bytes()
        {
            return Err(PublishError::LocalApply(
                "the renamed publication no longer matches its capture",
            ));
        }
        evidence.last_write_time_100ns = live.last_write_time_100ns;
        evidence.usn = live.usn;
    }
    // A converged intent's local version was deliberately omitted from the
    // commit. Mark against the version in the actual selected catalog (or the
    // newly committed record for a real publication), never the intent's now
    // nonexistent version record.
    let selected_record = committed_ops
        .iter()
        .rev()
        .find(|op| op.record.item_id == item_id)
        .map(|op| &op.record);
    let version = match selected_record {
        Some(record) => record.content_version_id,
        None => committed
            .get(item_id)
            .and_then(|state| state.content_version_id),
    }
    .ok_or(PublishError::UnsupportedFormat)?;
    let identity = hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
        ctx.workspace,
        item_id,
        version,
    );
    let mark = apply::mark_published_in_sync;
    #[cfg(test)]
    let mark = tests::publication_marker(mark);
    let absolute = ctx.root.join(&path);
    let marked = mark(
        &absolute,
        &identity,
        &evidence,
        generation,
        entry.observed_generation,
    )
    .map_err(PublishError::LocalApply)?;
    let marked = match marked {
        Some(usn) => Some(usn),
        None if generation == entry.observed_generation => {
            let object = entry
                .object_ref
                .as_ref()
                .ok_or(PublishError::UnsupportedFormat)?;
            completed_conversion_usn(ctx, &absolute, &identity, &evidence, object).await?
        }
        None => None,
    };
    if let Some(usn) = marked {
        if item_id == observation_item
            && let Ok(usn) = u64::try_from(usn)
        {
            ctx.state
                .update_observed_usn(
                    ctx.connection,
                    observation_item,
                    entry.observed_generation,
                    usn,
                )
                .await?;
        }
    } else if generation == entry.observed_generation {
        return Err(PublishError::LocalApply(
            "the published source no longer matches its capture",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Journaled local action execution (single executor for every path)
// ---------------------------------------------------------------------------

/// Successful applications and replacement intents are distinct outcomes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LocalActionOutcome {
    pub applied: usize,
    /// Refused actions whose replacement work has not completed yet.
    pub requeued: usize,
}

fn local_action_path(action: &LocalAction) -> Option<std::path::PathBuf> {
    action
        .target_path
        .as_ref()
        .or(action.source_path.as_ref())
        .cloned()
}

fn strictly_descendant(path: &std::path::Path, parent: &std::path::Path) -> bool {
    path != parent && path.starts_with(parent)
}

fn deferred_action(action: &LocalAction, parents: &[std::path::PathBuf]) -> bool {
    let Some(path) = local_action_path(action) else {
        return false;
    };
    parents
        .iter()
        .any(|parent| strictly_descendant(&path, parent))
}

async fn deferred_create_paths<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    actions: &[LocalAction],
) -> Result<Vec<std::path::PathBuf>, PublishError> {
    let mut paths = Vec::new();
    for action in actions {
        if action.state != LocalActionState::Requeued
            || action.kind != StateActionKind::CreatePlaceholder
        {
            continue;
        }
        let operation = OperationId::from_uuid(*action.action_id.as_uuid())
            .map_err(|_| PublishError::UnsupportedFormat)?;
        let pending = ctx
            .state
            .outbox_entry(ctx.connection, operation)
            .await?
            .is_none_or(|entry| entry.state != OutboxState::Complete);
        if pending && let Some(path) = local_action_path(action) {
            paths.push(path);
        }
    }
    Ok(paths)
}

/// Executes pending local actions with durable `InProgress` coverage before
/// any filesystem effect, then hands successful actions to the observer's
/// echo table. Execution failures return to `Pending`; a changed guard keeps
/// the original common base and source path until its replacement completes.
pub async fn execute_pending_actions<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
) -> Result<LocalActionOutcome, PublishError> {
    let mut pending: VecDeque<_> = ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Pending))
        .await?
        .into_iter()
        .collect();
    // SQL replay blocks put creates before renames and renames before deletes
    // when timestamps tie. Restore the two explicit path exceptions: vacate a
    // conflict name before creating its peer, and remove an old-path child
    // before its directory carries it away.
    plan::order_replay_dependencies(&mut pending);
    // Resume a crash between retiring an action and recording its replacement.
    // The action UUID also identifies that replacement, so retries do not
    // duplicate work, even after the replacement has completed.
    let requeued = ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Requeued))
        .await?;
    let mut deferred_paths = deferred_create_paths(ctx, &requeued).await?;
    pending.extend(requeued);
    let mut outcome = LocalActionOutcome::default();
    while let Some(row) = pending.pop_front() {
        // A refused directory create leaves its descendants pending for the
        // next plan. Running them now would create a mixed tree inside the
        // foreign occupant; requeuing them would invent deletions for paths
        // that were never materialized.
        if deferred_action(&row, &deferred_paths) {
            continue;
        }
        if row.state == LocalActionState::Requeued {
            let operation = OperationId::from_uuid(*row.action_id.as_uuid())
                .map_err(|_| PublishError::UnsupportedFormat)?;
            if ctx
                .state
                .outbox_entry(ctx.connection, operation)
                .await?
                .is_some_and(|entry| entry.state == OutboxState::Complete)
            {
                // The replacement carried this intent; the refused action
                // itself never applied. Retiring its row must not sample the
                // live file as materialization evidence or register a provider
                // echo: an edit made after the replacement settled and before
                // this retirement is the user's local work.
                apply::retire_replaced_action(ctx.state, &row).await?;
                continue;
            }
        }
        let result = if row.state == LocalActionState::Requeued {
            Ok(false)
        } else {
            ctx.state
                .set_local_action_state(ctx.connection, row.action_id, LocalActionState::InProgress)
                .await?;
            async {
                let applied = execute_one_action(ctx, &row).await?;
                if applied {
                    let mut echo = ctx.echo.lock().await;
                    apply::complete_action(
                        ctx.state,
                        &row,
                        ctx.root,
                        LocalActionState::Applied,
                        &mut echo,
                    )
                    .await?;
                }
                Ok(applied)
            }
            .await
        };
        match result {
            Ok(true) => {
                outcome.applied += 1;
                if row.kind == StateActionKind::Rename
                    && row.new_version.is_some()
                    && row.old_version != row.new_version
                {
                    let update_id = plan::post_rename_update_id(row.action_id)?;
                    if let Some(update) = ctx.state.local_action(ctx.connection, update_id).await?
                        && update.state == LocalActionState::Pending
                        && !pending.iter().any(|queued| queued.action_id == update_id)
                    {
                        // The rename durably bound this update to the actual
                        // post-move USN. Execute it in this same pass, after
                        // the rename's echo handoff, without re-planning.
                        pending.push_back(update);
                    }
                }
            }
            Ok(false) => {
                if row.state != LocalActionState::Requeued {
                    ctx.state
                        .set_local_action_state(
                            ctx.connection,
                            row.action_id,
                            LocalActionState::Requeued,
                        )
                        .await?;
                    crate::sync::work_errors::record_action_failure(
                        ctx.state,
                        ctx.connection,
                        row.action_id,
                        &PublishError::LocalApply(
                            "the local guard changed; replacement local work is required",
                        ),
                    )
                    .await;
                }
                match record_requeued_intent(ctx, &row).await {
                    Ok(true) => {
                        outcome.requeued += 1;
                        if row.kind == StateActionKind::CreatePlaceholder
                            && let Some(path) = local_action_path(&row)
                        {
                            deferred_paths.push(path);
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        crate::sync::work_errors::record_action_failure(
                            ctx.state,
                            ctx.connection,
                            row.action_id,
                            &error,
                        )
                        .await;
                        return Err(error);
                    }
                }
            }
            Err(error) => {
                ctx.state
                    .set_local_action_state(
                        ctx.connection,
                        row.action_id,
                        LocalActionState::Pending,
                    )
                    .await?;
                // The failure is recorded after the attempt so the persisted
                // error always describes the most recent actual failure
                // (any earlier state advance already cleared stale errors).
                // Normal cancellation is never recorded as a failure.
                crate::sync::work_errors::record_action_failure(
                    ctx.state,
                    ctx.connection,
                    row.action_id,
                    &error,
                )
                .await;
                return Err(error);
            }
        }
    }
    Ok(outcome)
}


/// Recheck after this round closes its entries: a replacement may have just
/// published or converged. An unfinished replacement blocks the seal unless
/// its exact item is explicitly retained at the previous base; unrelated
/// items can still advance without losing the replacement's original context.
async fn requeued_intents_settled_or_retained<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    retained: &HashSet<ItemId>,
) -> Result<bool, PublishError> {
    for action in ctx
        .state
        .list_local_actions(ctx.connection, Some(LocalActionState::Requeued))
        .await?
    {
        let operation = OperationId::from_uuid(*action.action_id.as_uuid())
            .map_err(|_| PublishError::UnsupportedFormat)?;
        if !ctx
            .state
            .outbox_entry(ctx.connection, operation)
            .await?
            .is_some_and(|entry| entry.state == OutboxState::Complete)
            && action.item_id.is_none_or(|item| !retained.contains(&item))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Replaces an interrupted action with an observation of the current file,
/// never with an acknowledgement that the interrupted mutation succeeded.
/// A placeholder creation whose target is now held by a foreign or
/// unverifiable local file adopts **no** part of that occupant: the occupant
/// is preserved untouched as a separately identified local creation at the
/// contested name, so the next round's name-conflict resolution retains both
/// files instead of overwriting the remote item's content identity.
/// Returns whether the replacement still needs reconciliation/publication.
async fn record_requeued_intent<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    row: &LocalAction,
) -> Result<bool, PublishError> {
    let operation = OperationId::from_uuid(*row.action_id.as_uuid())
        .map_err(|_| PublishError::UnsupportedFormat)?;
    if let Some(entry) = ctx.state.outbox_entry(ctx.connection, operation).await? {
        return Ok(entry.state != OutboxState::Complete);
    }
    let item_id = row
        .item_id
        .ok_or(PublishError::LocalApply("requeued action lacks an item"))?;
    let mut path = row
        .source_path
        .as_ref()
        .or(row.target_path.as_ref())
        .ok_or(PublishError::LocalApply(
            "requeued action lacks a local path",
        ))?;
    if row.kind == StateActionKind::Rename
        && row.source_path.as_ref().is_some_and(|source| {
            std::fs::symlink_metadata(ctx.root.join(source))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        })
        && expected_guard_state(ctx, row).await?.is_some()
    {
        // The rename landed but its paired update lacked durable post-move
        // evidence. The journaled NTFS identity proves this destination is
        // the same object, so reconcile its current bytes as local work
        // instead of inferring a deletion at the vacated source.
        if let Some(target) = row.target_path.as_ref() {
            path = target;
        }
    }
    let mut created: Option<hfdrive_state::ItemRecord> = None;
    let intent = match std::fs::symlink_metadata(ctx.root.join(path)) {
        Ok(metadata) if metadata.is_file() => {
            save_capture_source(ctx.state, ctx.connection, operation, path).await?;
            // An interrupted create never succeeded locally, so a present
            // file is this item's content only when it is the item's exact
            // placeholder. Every other occupant is a local creation of its
            // own and keeps its own identity and payload.
            let occupied_create = row.kind == StateActionKind::CreatePlaceholder && {
                let (identity, _, _) = placeholder_identity(ctx, row).await?;
                !matches!(
                    apply::occupant_at(&ctx.root.join(path), ctx.workspace, &identity),
                    apply::Occupant::Owned
                )
            };
            if occupied_create {
                let item = ctx.state.item(ctx.connection, item_id).await?.ok_or(
                    PublishError::LocalApply("requeued create target is not registered"),
                )?;
                let parent_id = item
                    .parent_id
                    .ok_or(PublishError::LocalApply("the sync root cannot be requeued"))?;
                let modified_at = display_timestamp(now_100ns());
                let live =
                    hfdrive_windows::filesystem::volume::query_file_state(&ctx.root.join(path))
                        .map_err(|_| {
                            PublishError::LocalApply("the requeued file identity could not be read")
                        })?;
                let creation = hfdrive_state::ItemRecord {
                    connection_id: ctx.connection,
                    item_id: ItemId::new(),
                    parent_id: Some(parent_id),
                    name: item.name.clone(),
                    name_key: String::from_utf8(hfdrive_core::names::collision_key(&item.name))
                        .expect("collision keys are UTF-8"),
                    kind: hfdrive_state::ItemKind::File,
                    revision: operation,
                    content_version_id: None,
                    deleted: false,
                    metadata_json: serde_json::json!({
                        "size": metadata.len(),
                        "modified_at": modified_at,
                        "file_id": hex::encode(live.identity.file_id),
                    }),
                };
                let intent = SyncIntent::Create {
                    item_id: *creation.item_id.as_uuid(),
                    parent_id: *parent_id.as_uuid(),
                    name: item.name,
                    kind: IntentKind::File,
                    content: Some(PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at,
                    }),
                };
                created = Some(creation);
                intent
            } else {
                SyncIntent::Content {
                    item_id: *item_id.as_uuid(),
                    content: PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at: display_timestamp(now_100ns()),
                    },
                }
            }
        }
        Ok(metadata) if metadata.is_dir() => {
            let item =
                ctx.state
                    .item(ctx.connection, item_id)
                    .await?
                    .ok_or(PublishError::LocalApply(
                        "requeued directory is not registered",
                    ))?;
            let parent_id = item
                .parent_id
                .ok_or(PublishError::LocalApply("the sync root cannot be requeued"))?;
            let occupied_create = row.kind == StateActionKind::CreatePlaceholder && {
                let (identity, _, _) = placeholder_identity(ctx, row).await?;
                !matches!(
                    apply::occupant_at(&ctx.root.join(path), ctx.workspace, &identity),
                    apply::Occupant::Owned
                )
            };
            if occupied_create {
                let modified_at = display_timestamp(now_100ns());
                let live =
                    hfdrive_windows::filesystem::volume::query_file_state(&ctx.root.join(path))
                        .map_err(|_| {
                            PublishError::LocalApply(
                                "the requeued directory identity could not be read",
                            )
                        })?;
                let creation = hfdrive_state::ItemRecord {
                    connection_id: ctx.connection,
                    item_id: ItemId::new(),
                    parent_id: Some(parent_id),
                    name: item.name.clone(),
                    name_key: String::from_utf8(hfdrive_core::names::collision_key(&item.name))
                        .expect("collision keys are UTF-8"),
                    kind: hfdrive_state::ItemKind::Directory,
                    revision: operation,
                    content_version_id: None,
                    deleted: false,
                    metadata_json: serde_json::json!({
                        "modified_at": modified_at,
                        "file_id": hex::encode(live.identity.file_id),
                    }),
                };
                let intent = SyncIntent::Create {
                    item_id: *creation.item_id.as_uuid(),
                    parent_id: *parent_id.as_uuid(),
                    name: item.name,
                    kind: IntentKind::Directory,
                    content: None,
                };
                created = Some(creation);
                intent
            } else {
                SyncIntent::Move {
                    item_id: *item_id.as_uuid(),
                    parent_id: *parent_id.as_uuid(),
                    name: item.name,
                }
            }
        }
        Ok(_) => {
            return Err(PublishError::LocalApply(
                "requeued path is not an ordinary file or directory",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if matches!(
                row.kind,
                StateActionKind::UpdatePlaceholder | StateActionKind::Rename
            ) {
                if let Some(target) = row.target_path.as_ref().filter(|target| *target != path) {
                    // A landed rename or relocated child is not a local
                    // deletion. Preserve the target without adopting an
                    // unproven occupant as this item's replacement content.
                    if !matches!(apply::probe(&ctx.root.join(target)), apply::Probe::Missing) {
                        return Err(PublishError::LocalApply(
                            "requeued action target must be reconciled before inferring deletion",
                        ));
                    }
                }
            }
            SyncIntent::Delete {
                item_id: *item_id.as_uuid(),
            }
        }
        Err(_) => {
            return Err(PublishError::LocalApply(
                "requeued local metadata could not be read",
            ));
        }
    };
    let base = ctx.state.baseline(ctx.connection).await?.applied_commit;
    match created {
        // A fresh local creation has no sealed base record: its base is the
        // namespace in which it first appears. Its registry row and intent
        // commit together, exactly as a captured local create observation.
        Some(item) => {
            let entry = intent_entry(
                ctx.connection,
                operation,
                Some(item.item_id),
                base,
                None,
                0,
                &intent,
            )
            .map_err(|_| PublishError::UnsupportedFormat)?;
            ctx.state
                .record_observed_work(Some(item), entry, None)
                .await?;
        }
        None => {
            let base_json = match base {
                Some(commit) => ctx
                    .state
                    .get_common_base(ctx.connection, item_id, commit)
                    .await?
                    .map(|base| base.item_json),
                None => None,
            };
            let observation = ctx
                .state
                .bump_observation(ctx.connection, item_id, None)
                .await?;
            let entry = intent_entry(
                ctx.connection,
                operation,
                Some(item_id),
                base,
                base_json,
                observation.generation,
                &intent,
            )
            .map_err(|_| PublishError::UnsupportedFormat)?;
            ctx.state.record_observed_work(None, entry, None).await?;
        }
    }
    Ok(true)
}

/// Executes one journaled action. Returns `false` when a guard refused and
/// fresh local work must replace the interrupted action.
async fn execute_one_action<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    row: &LocalAction,
) -> Result<bool, PublishError> {
    let target = row.target_path.clone();
    let source = row.source_path.clone();
    match row.kind {
        StateActionKind::Other => {
            // PreserveDirty: deterministic recovery target from the action id.
            if let Some(source) = &source {
                apply::preserve_dirty(&ctx.root.join(source), ctx.recovery_dir, row.action_id)
                    .map_err(PublishError::LocalApply)?;
            }
        }
        StateActionKind::CreatePlaceholder => {
            let Some(path) = &target else {
                return Ok(false);
            };
            let parent = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Ok(false);
            };
            let (identity, size, directory) = placeholder_identity(ctx, row).await?;
            let create = hfdrive_windows::cfapi::ops::PlaceholderCreate {
                name: name.to_owned(),
                metadata: apply::metadata_spec(size, now_100ns(), directory),
                identity,
                mark_in_sync: true,
            };
            let create_placeholders = apply::create_placeholders;
            #[cfg(test)]
            let create_placeholders = tests::placeholder_creator(create_placeholders);
            let mut outcomes = create_placeholders(&ctx.root.join(&parent), &[create])
                .map_err(PublishError::LocalApply)?;
            // K04/G14: every per-entry outcome is inspected; only a real
            // `Created`, or an `AlreadyExists` target holding this item's
            // exact expected HFDR placeholder identity, ever succeeds.
            let absolute = ctx.root.join(path);
            let mut satisfied = false;
            for outcome in &mut outcomes {
                if outcome.name != name {
                    return Err(PublishError::LocalApply(
                        "placeholder creation returned an outcome for a different entry",
                    ));
                }
                match apply::classify_creation(path, &outcome.outcome, || {
                    apply::occupant_at(&absolute, ctx.workspace, &identity)
                }) {
                    apply::CreationOutcome::Created { .. }
                    | apply::CreationOutcome::AlreadyCreated => satisfied = true,
                    // A foreign or unverifiable occupant is preserved untouched
                    // and becomes fresh local work for reconciliation.
                    apply::CreationOutcome::Occupied(_) => return Ok(false),
                    // The entry itself failed with an OS error: a real failure,
                    // recorded by the caller and retried; never "created".
                    apply::CreationOutcome::EntryFailed { .. } => {
                        return Err(PublishError::LocalApply(
                            "placeholder creation failed for one entry",
                        ));
                    }
                }
            }
            outcomes.clear();
            if !satisfied {
                return Err(PublishError::LocalApply(
                    "placeholder creation returned no outcome",
                ));
            }
        }
        StateActionKind::Rename => {
            let (Some(from), Some(to)) = (&source, &target) else {
                return Ok(false);
            };
            let Some((_expected_state, expected, generation)) =
                expected_guard_state(ctx, row).await?
            else {
                return Ok(false);
            };
            let case_only = hfdrive_windows::filesystem::names::windows_case_equivalent(
                &from.to_string_lossy(),
                &to.to_string_lossy(),
            ) && !hfdrive_windows::filesystem::names::windows_exact_equal(
                &from.to_string_lossy(),
                &to.to_string_lossy(),
            );
            let intermediate = apply::rename_intermediate(to, row.action_id);
            let rename_outcome = match apply::rename_local(
                ctx.root,
                from,
                to,
                case_only,
                &intermediate,
                Some(&expected),
                generation,
            ) {
                Ok(outcome) => outcome,
                Err(apply::RENAME_UNPROVEN | apply::RENAME_OCCUPIED) => return Ok(false),
                Err(error) => return Err(PublishError::LocalApply(error)),
            };
            let post_rename = match &rename_outcome {
                apply::RenameOutcome::Applied { post_rename, .. } => Some(post_rename.clone()),
                apply::RenameOutcome::AlreadyMoved { .. } => None,
            };
            if row.new_version.is_some() && row.old_version != row.new_version {
                let update_id = plan::post_rename_update_id(row.action_id)?;
                if let Some(update) = ctx.state.local_action(ctx.connection, update_id).await? {
                    if update.item_id != row.item_id
                        || update.kind != StateActionKind::UpdatePlaceholder
                        || update.old_version != row.old_version
                        || update.new_version != row.new_version
                        || update.source_path != row.target_path
                        || update.target_path != row.target_path
                    {
                        return Err(PublishError::UnsupportedFormat);
                    }
                    if matches!(
                        update.state,
                        LocalActionState::Pending | LocalActionState::InProgress
                    ) && update.expected_usn.is_none()
                    {
                        // A legacy or interrupted row without post-move
                        // evidence cannot distinguish an edit from the move.
                        return Ok(false);
                    }
                } else {
                    if !matches!(rename_outcome, apply::RenameOutcome::Applied { .. }) {
                        // The move landed before this attempt but no durable
                        // post-move USN exists. Never sample a possibly edited
                        // destination and bless that edit as the update guard.
                        return Ok(false);
                    }
                    let Some(post_rename) = post_rename else {
                        return Ok(false);
                    };
                    let Some(old_version) = row.old_version else {
                        return Ok(false);
                    };
                    let old_object = version_object(ctx, old_version).await?;
                    let target = ctx.root.join(to);
                    let (live, digest, size) = tokio::task::spawn_blocking(move || {
                        hfdrive_windows::filesystem::snapshot::read_hashed_coherent(&target)
                    })
                    .await
                    .map_err(|_| PublishError::LocalApply("the post-rename proof was interrupted"))?
                    .map_err(|_| {
                        PublishError::LocalApply(
                            "the post-rename destination could not be inspected",
                        )
                    })?;
                    if live.identity.volume_serial_number
                        != post_rename.identity.volume_serial_number
                        || live.identity.file_id != post_rename.identity.file_id
                        || live.last_write_time_100ns != post_rename.last_write_time_100ns
                        || size != post_rename.size
                        || size != old_object.size
                        || digest != *old_object.sha256.as_bytes()
                    {
                        return Ok(false);
                    }
                    let Some(expected_usn) = live.usn.and_then(|usn| u64::try_from(usn).ok())
                    else {
                        return Ok(false);
                    };
                    ctx.state
                        .record_local_action(LocalAction {
                            connection_id: ctx.connection,
                            action_id: update_id,
                            item_id: row.item_id,
                            kind: StateActionKind::UpdatePlaceholder,
                            expected_file_id: row.expected_file_id.clone(),
                            expected_generation: row.expected_generation,
                            expected_usn: Some(expected_usn),
                            old_version: row.old_version,
                            new_version: row.new_version,
                            source_path: Some(to.clone()),
                            target_path: Some(to.clone()),
                            recovery_path: None,
                            state: LocalActionState::Pending,
                        })
                        .await?;
                }
                #[cfg(test)]
                tests::after_post_rename_evidence();
            }
        }
        StateActionKind::UpdatePlaceholder => {
            let (Some(path), Some(version)) = (&target, row.new_version) else {
                return Ok(false);
            };
            let Some((expected_state, _, _)) = expected_guard_state(ctx, row).await? else {
                // Expectation cannot be proven: preserve the old bytes and
                // replace this action with a fresh local intent.
                return Ok(false);
            };
            // A combined Resolve journals its rename as a separate preceding
            // action. By this point the durable post-rename guard has been
            // proved, so the fallible version lookup cannot strand an
            // unrecoverable half-renamed UpdatePlaceholder row.
            let object = version_object(ctx, version).await?;
            let Some(item_id) = row.item_id else {
                return Ok(false);
            };
            let identity = apply::file_identity(ctx.workspace, item_id, version);
            let range =
                hfdrive_core::storage::ByteRange::new(0, expected_state.size, expected_state.size)
                    .map_err(|_| PublishError::UnsupportedFormat)?;
            let spec = hfdrive_windows::cfapi::ops::UpdateSpec {
                metadata: apply::metadata_spec(object.size, now_100ns(), false),
                identity,
                invalidate: vec![range],
            };
            let update = apply::update_placeholder;
            #[cfg(test)]
            let update = tests::placeholder_updater(update);
            match update(&ctx.root.join(path), &spec, &expected_state) {
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { .. }) => {}
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(_)) => return Ok(false),
                Err(error) => return Err(PublishError::LocalApply(error)),
            }
        }
        StateActionKind::DeletePlaceholder => {
            let Some(journaled) = source.as_ref().or(target.as_ref()) else {
                return Ok(false);
            };
            // An ancestor rename may already have carried the child to the
            // alternate path journaled at bind time. Only proven old-source
            // absence selects it; a present foreign occupant still fails the
            // exact identity/USN guard below.
            let path = if matches!(
                apply::probe(&ctx.root.join(journaled)),
                apply::Probe::Missing
            ) {
                target.as_ref().unwrap_or(journaled)
            } else {
                journaled
            };
            let Some((_expected_state, expected, generation)) =
                expected_guard_state(ctx, row).await?
            else {
                if target.as_ref().is_some_and(|alternate| {
                    alternate != journaled
                        && matches!(
                            apply::probe(&ctx.root.join(alternate)),
                            apply::Probe::Present(_)
                        )
                }) {
                    return Ok(false);
                }
                // Proven absence at every possible location already satisfies
                // deletion. Every other guard/query failure preserves the path.
                return Ok(matches!(
                    apply::probe(&ctx.root.join(path)),
                    apply::Probe::Missing
                ));
            };
            let Some(item_id) = row.item_id else {
                return Ok(false);
            };
            let identity = apply::journaled_identity(ctx.workspace, item_id, row.old_version);
            match apply::delete_local(ctx.root, path, Some(&expected), generation, Some(&identity))
            {
                Ok(apply::ApplyOutcome::Applied { .. })
                | Ok(apply::ApplyOutcome::AlreadySatisfied) => {}
                _ => return Ok(false),
            }
        }
        StateActionKind::SetPin
        | StateActionKind::Hydrate
        | StateActionKind::Dehydrate
        | StateActionKind::ConvertToNormal => {
            // Pin/free-space actions run through the controller's dedicated
            // commands, which carry their own evidence bundles.
            return Ok(false);
        }
    }
    Ok(true)
}

/// Builds the placeholder identity and display size for a create action from
/// the durable registry.
async fn placeholder_identity<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    row: &LocalAction,
) -> Result<
    (
        hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        u64,
        bool,
    ),
    PublishError,
> {
    let item_id = row
        .item_id
        .ok_or(PublishError::LocalApply("journaled action lacks an item"))?;
    let item = ctx
        .state
        .item(ctx.connection, item_id)
        .await?
        .ok_or(PublishError::LocalApply(
            "journaled action references an unknown item",
        ))?;
    let directory = item.kind == hfdrive_state::ItemKind::Directory;
    let (digest_size, size) = registry_digest(&item);
    let _ = digest_size;
    let identity = match (directory, row.new_version) {
        (false, Some(version)) => apply::file_identity(ctx.workspace, item_id, version),
        _ => apply::directory_identity(ctx.workspace, item_id),
    };
    Ok((identity, size.unwrap_or(0), directory))
}

/// Reads one immutable version record for its payload binding. Delegates to
/// the shared remote resolver so the binding rules (workspace agreement,
/// required Xet identifier, missing-record retry class) live in one place.
async fn version_object<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    version: VersionId,
) -> Result<ObjectRef, PublishError> {
    Ok(crate::sync::remote::version_object(ctx.remote, ctx.workspace, version, ctx.cancel).await?)
}

/// Rebuilds the expected guard state from the journaled expectation and the
/// live file. A landed rename proves its destination (or case-only
/// intermediate) by identity/generation: its own move changed the USN and
/// the executor must only acknowledge it, never move an unrelated occupant.
/// Unreadable metadata is a retryable failure, never a changed/missing guard.
/// A child carried by an ancestor rename is probed at its journaled target
/// only when the old source is absent. Unlike the renamed object itself,
/// this update fallback must still match the exact journaled USN.
async fn expected_guard_state<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    row: &LocalAction,
) -> Result<
    Option<(
        hfdrive_windows::filesystem::volume::FileState,
        crate::sync::apply::ExpectedLocal,
        u64,
    )>,
    PublishError,
> {
    let Some(source_path) = row.source_path.as_ref().or(row.target_path.as_ref()) else {
        return Ok(None);
    };
    let (live, relocated) = match apply::probe(&ctx.root.join(source_path)) {
        apply::Probe::Present(live) => (live, false),
        apply::Probe::Missing => {
            if !matches!(
                row.kind,
                StateActionKind::UpdatePlaceholder
                    | StateActionKind::Rename
                    | StateActionKind::DeletePlaceholder
            ) {
                return Ok(None);
            }
            let Some(target) = row
                .target_path
                .as_ref()
                .filter(|target| *target != source_path)
            else {
                return Ok(None);
            };
            match apply::probe(&ctx.root.join(target)) {
                apply::Probe::Present(live) => (live, row.kind == StateActionKind::Rename),
                apply::Probe::Missing => {
                    let Some(intermediate) = apply::case_rename_intermediate(row) else {
                        return Ok(None);
                    };
                    match apply::probe(&ctx.root.join(intermediate)) {
                        apply::Probe::Present(live) => (live, true),
                        apply::Probe::Missing => return Ok(None),
                        apply::Probe::Unreadable => {
                            return Err(PublishError::LocalApply(
                                "local rename intermediate could not be inspected",
                            ));
                        }
                    }
                }
                apply::Probe::Unreadable => {
                    return Err(PublishError::LocalApply(
                        "local action target could not be inspected",
                    ));
                }
            }
        }
        apply::Probe::Unreadable => {
            return Err(PublishError::LocalApply(
                "local action source could not be inspected",
            ));
        }
    };
    let (Some(file_id), Some(expected_generation), Some(item_id)) = (
        row.expected_file_id.as_deref().and_then(parse_hex_file_id),
        row.expected_generation,
        row.item_id,
    ) else {
        return Ok(None);
    };
    let expected = crate::sync::apply::ExpectedLocal {
        file_id,
        volume_serial_number: live.identity.volume_serial_number,
        generation: expected_generation,
        usn: row.expected_usn.and_then(|value| i64::try_from(value).ok()),
    };
    let generation = ctx
        .state
        .observation(ctx.connection, item_id)
        .await?
        .map(|observation| observation.generation)
        .unwrap_or(expected.generation);
    let verified = if relocated {
        apply::relocated_object(&live, &expected, generation)
    } else {
        // A combined Resolve update reaches here only after the rename has
        // persisted the destination's actual USN. Identity alone is not enough:
        // an edit after that durable evidence must refuse invalidation.
        apply::verify_expected(&expected, &live, generation)
    };
    Ok(verified.then_some((live, expected, generation)))
}

/// Parses a journaled 32-hex-digit NTFS file identity.
pub fn parse_hex_file_id(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32 {
        return None;
    }
    let mut file_id = [0u8; 16];
    for index in 0..16 {
        file_id[index] = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(file_id)
}

/// Binds each planned action to the live local file identity, generation and
/// USN at persist time.
///
/// The **source** path is where the local file exists before the action: the
/// action's expected state resolved in the expected/base namespace. The
/// **target** path is the reconciled location: the action's target state
/// resolved in the complete reconciled target namespace (committed remote
/// view plus the plan's target operations) — never an earlier base location,
/// so a rename whose parent also moved and a case-only rename both get their
/// distinct, correct paths. The target honours a deterministic local alias.
async fn bind_action_facts<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planned: &ReconcilePlan,
    sources: &PlanSources,
) -> Result<HashMap<ActionId, ActionFacts>, PublishError> {
    bind_action_facts_for_round(ctx, planned, sources, &HashSet::new(), &HashMap::new()).await
}

async fn bind_action_facts_for_round<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    planned: &ReconcilePlan,
    sources: &PlanSources,
    command_only_moves: &HashSet<OperationId>,
    observation_items: &HashMap<ItemId, ItemId>,
) -> Result<HashMap<ActionId, ActionFacts>, PublishError> {
    let source_locations = source_locations(sources, command_only_moves);
    let target_locations = target_locations(sources, planned);
    let mut facts = HashMap::new();
    for action in &planned.local_actions {
        let expected_path = action.expected.as_ref().and_then(|state| {
            let directory_command = action.target.as_ref().is_some_and(|target| {
                target.kind == ItemKind::Directory
                    && command_only_moves.contains(&target.item_revision)
            });
            if directory_command {
                observed_source_action_path(&source_locations, state)
            } else {
                action_path(&source_locations, state)
            }
        });
        let mut target_path = action
            .target
            .as_ref()
            .and_then(|state| action_path(&target_locations, state));
        if let (Some(alias), Some(path)) = (action.local_alias.as_ref(), target_path.as_mut()) {
            path.set_file_name(alias);
        }
        let mut fact = ActionFacts {
            source_path: expected_path.clone(),
            target_path: target_path.clone(),
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
        };
        // A recovered conflict copy owns the original file's bytes but has no
        // observation row of its own. Journal the original item's generation
        // into the copy's rename guard; execution and startup recovery then
        // consume this durable value instead of looking up the new item ID.
        let observation_item = observation_items
            .get(&action.item_id)
            .copied()
            .unwrap_or(action.item_id);
        if let Some(path) = &expected_path {
            if let Ok(live) =
                hfdrive_windows::filesystem::volume::query_file_state(&ctx.root.join(path))
            {
                fact.expected_file_id = Some(hex_file_id(&live.identity.file_id));
                fact.expected_usn = live.usn.and_then(|value| u64::try_from(value).ok());
                fact.expected_generation = ctx
                    .state
                    .observation(ctx.connection, observation_item)
                    .await?
                    .map(|observation| observation.generation);
            }
        }
        if expected_path.is_none() {
            fact.expected_generation = ctx
                .state
                .observation(ctx.connection, observation_item)
                .await?
                .map(|observation| observation.generation);
        }
        facts.insert(action.action_id, fact);
    }
    // The update half of a combined Resolve runs at the rename destination.
    // Its object identity and generation come from the rename's source; the
    // exact post-rename USN is proved from the live destination after the
    // durable rename edge, never guessed before the filesystem effect.
    for action in &planned.local_actions {
        if action.action != hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder {
            continue;
        }
        let Some(rename) = planned.local_actions.iter().find(|rename| {
            rename.item_id == action.item_id
                && rename.action == hfdrive_core::reconcile::LocalActionKind::Rename
                && facts.get(&rename.action_id).is_some_and(|rename_facts| {
                    facts.get(&action.action_id).is_some_and(|update_facts| {
                        rename_facts.source_path != rename_facts.target_path
                            && update_facts.source_path == rename_facts.target_path
                            && update_facts.target_path == rename_facts.target_path
                    })
                })
        }) else {
            continue;
        };
        let (file_id, generation) = facts
            .get(&rename.action_id)
            .map(|facts| (facts.expected_file_id.clone(), facts.expected_generation))
            .unwrap_or((None, None));
        if let Some(facts) = facts.get_mut(&action.action_id) {
            facts.expected_file_id = file_id;
            facts.expected_generation = generation;
            facts.expected_usn = None;
        }
    }

    // Keep a delete's old source as its normal execution path, but also
    // journal where an ancestor directory rename carries that child. If the
    // process stops between those two actions, recovery must inspect and
    // delete the relocated child rather than accepting old-path absence.
    let directory_moves: Vec<(std::path::PathBuf, std::path::PathBuf)> = planned
        .local_actions
        .iter()
        .filter(|action| {
            action.action == hfdrive_core::reconcile::LocalActionKind::Rename
                && action
                    .target
                    .as_ref()
                    .is_some_and(|target| target.kind == ItemKind::Directory)
        })
        .filter_map(|action| {
            let bound = facts.get(&action.action_id)?;
            Some((bound.source_path.clone()?, bound.target_path.clone()?))
        })
        .collect();
    for action in &planned.local_actions {
        if action.action != hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder {
            continue;
        }
        let Some(bound) = facts.get_mut(&action.action_id) else {
            continue;
        };
        if bound.target_path.is_some() {
            continue;
        }
        let Some(source) = bound.source_path.clone() else {
            continue;
        };
        for (old_parent, new_parent) in &directory_moves {
            if let Ok(suffix) = source.strip_prefix(old_parent)
                && !suffix.as_os_str().is_empty()
            {
                bound.target_path = Some(new_parent.join(suffix));
                break;
            }
        }
    }
    Ok(facts)
}

fn hex_file_id(file_id: &[u8; 16]) -> String {
    file_id.iter().map(|byte| format!("{byte:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Payload upload (capture -> Xet checkpoints -> bound object)
// ---------------------------------------------------------------------------

/// Drives one content entry through capture and the three native Xet
/// checkpoints, persisting each durable boundary before the next external
/// effect.
///
/// Durable chain (the state machine's legal edges): a fresh capture binds its
/// staged file through `SnapshotReady` (or `Recaptured` + `SnapshotReady` when
/// an earlier staged capture died), then the upload advances `PayloadReady`.
/// An entry that already staged a usable coherent snapshot resumes upload
/// from that file and never recaptures.
///
/// Every real failure (capture, upload checkpoint, journal/state write) is
/// recorded against this operation's transfer and outbox work rows with its
/// classified code, after the attempt — so a stored error always describes
/// the newest actual failure. Normal cancellation records nothing.
pub async fn upload_entry<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
) -> Result<(), PublishError> {
    let result = upload_entry_inner(ctx, entry).await;
    if let Err(error) = &result {
        let transfer = transfer_id_for(entry.operation_id);
        ctx.record_transfer_failure(transfer, error).await;
        ctx.record_outbox_failure(entry.operation_id, error).await;
    }
    result
}

async fn upload_entry_inner<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    entry: &OutboxEntry,
) -> Result<(), PublishError> {
    let intent = parse_intent(entry).map_err(|_| PublishError::UnsupportedFormat)?;
    let Some(pending) = intent.pending_content() else {
        return Ok(());
    };
    let item_id = intent.item_id();
    let upload_id = hfdrive_core::ids::UploadId::from_uuid(pending.upload_id)
        .map_err(|_| PublishError::UnsupportedFormat)?;

    // Resume from a durable staged capture when it is uploadable. An
    // unusable staged capture (row missing after reconciliation, still
    // capturing, or missing its size/digest) is a recapture signal, never a
    // silent fallback: the fresh capture is re-bound below through the legal
    // transition edge before any upload.
    let (mut journal, bound_snapshot, _, capture_source) =
        load_journal_with_capture(ctx.state, ctx.connection, entry.operation_id).await?;
    let mut staged = None;
    if let Some(snapshot_id) = entry.snapshot_id {
        match ctx.state.snapshot(ctx.connection, snapshot_id).await {
            Ok(Some(row)) => {
                if let Ok(payload) = staged_payload(entry, &row) {
                    staged = Some(payload);
                }
            }
            Ok(None) => {
                return Err(PublishError::Capture {
                    code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
                    detail: "staged snapshot row is missing".to_owned(),
                });
            }
            Err(error) => return Err(PublishError::State(error)),
        }
    }

    let staged = match staged {
        Some(staged) => {
            if journal.capture.is_none() {
                return Err(PublishError::Capture {
                    code: crate::sync::work_errors::codes::CAPTURE_EVIDENCE_MISSING,
                    detail: "capture evidence is missing for a staged payload".to_owned(),
                });
            }
            staged
        }
        None => {
            if journal.capture.is_some() && bound_snapshot.is_some() && entry.snapshot_id.is_none()
            {
                return Err(PublishError::Capture {
                    code: crate::sync::work_errors::codes::SNAPSHOT_UNAVAILABLE,
                    detail: "the evidence-bearing capture must be recovered, not replaced"
                        .to_owned(),
                });
            }
            let source = match capture_source {
                Some(source) => source,
                None => item_path(ctx, item_id)
                    .await
                    .ok_or_else(|| PublishError::Capture {
                        code: crate::sync::work_errors::codes::SOURCE_UNAVAILABLE,
                        detail: "the source path is unknown".to_owned(),
                    })?,
            };
            let snapshot_id = if let Some(snapshot_id) = bound_snapshot {
                snapshot_id
            } else {
                let snapshots = ctx.state.list_snapshots(ctx.connection).await?;
                snapshots
                    .into_iter()
                    .filter(|snapshot| {
                        snapshot.operation_id == Some(entry.operation_id)
                            && snapshot.status == hfdrive_state::SnapshotStatus::Capturing
                            && snapshot.size.is_none()
                            && snapshot.sha256.is_none()
                    })
                    .last()
                    .map(|snapshot| snapshot.snapshot_id)
                    .unwrap_or_else(SnapshotId::new)
            };
            let request = crate::sync::capture::CaptureRequest {
                connection_id: ctx.connection,
                source: ctx.root.join(&source),
                staging_dir: ctx.staging_dir.to_path_buf(),
                item_id,
                operation_id: entry.operation_id,
                snapshot_id,
                upload_id,
                expected: None,
                workspace: ctx.workspace,
            };
            let captured = match crate::sync::capture::capture_local_change_journaled(
                ctx.state,
                ctx.scheduler,
                *ctx.workspace.as_uuid(),
                &request,
                ctx.cancel,
            )
            .await
            {
                Ok(captured) => captured,
                Err(error) => {
                    return Err(PublishError::Capture {
                        code: error.error_code(),
                        detail: error.detail(),
                    });
                }
            };
            // Durable capture evidence before any network effect.
            journal.capture = Some(CaptureEvidence {
                volume_serial_number: captured.evidence.volume_serial_number,
                file_id: captured.evidence.file_id,
                size: captured.evidence.size,
                last_write_time_100ns: captured.evidence.last_write_time_100ns,
                usn: captured.evidence.usn,
            });
            save_journal(
                ctx.state,
                ctx.connection,
                entry.operation_id,
                &journal,
                TransferState::InProgress,
            )
            .await?;

            // Bind the staged file to the entry through the legal edge:
            // Observed -> SnapshotReady; a dead prior capture recaptures
            // through Recaptured (-> Observed) first. These transitions clear
            // stale work errors, so a failure below records its new cause
            // afterwards.
            match entry.state {
                OutboxState::Observed => {
                    ctx.state
                        .transition_outbox(
                            ctx.connection,
                            entry.operation_id,
                            OutboxTransition::SnapshotReady { snapshot_id },
                        )
                        .await?;
                }
                OutboxState::SnapshotReady => {
                    ctx.state
                        .transition_outbox(
                            ctx.connection,
                            entry.operation_id,
                            OutboxTransition::Recaptured { snapshot_id },
                        )
                        .await?;
                    ctx.state
                        .transition_outbox(
                            ctx.connection,
                            entry.operation_id,
                            OutboxTransition::SnapshotReady { snapshot_id },
                        )
                        .await?;
                }
                _ => {
                    return Err(PublishError::Capture {
                        code: crate::sync::work_errors::codes::INVALID_STATE,
                        detail: "upload is only valid before payload binding".to_owned(),
                    });
                }
            }
            captured.staged
        }
    };
    let snapshot: StableSnapshot = staged.stable_snapshot();

    // Resume at the first missing durable boundary. Re-ingesting after CAS
    // commitment wastes sessions and cannot add evidence for the key binding.
    if journal.ingested.is_none() && journal.cas_committed.is_none() {
        journal.ingested = Some(ctx.remote.ingest_payload(&snapshot, ctx.cancel).await?);
        save_journal(
            ctx.state,
            ctx.connection,
            entry.operation_id,
            &journal,
            TransferState::InProgress,
        )
        .await?;
    }
    if journal.cas_committed.is_none() {
        let ingested = journal
            .ingested
            .as_ref()
            .ok_or(PublishError::UnsupportedFormat)?;
        journal.cas_committed = Some(
            ctx.remote
                .commit_payload_cas(&snapshot, ingested, ctx.cancel)
                .await?,
        );
        save_journal(
            ctx.state,
            ctx.connection,
            entry.operation_id,
            &journal,
            TransferState::InProgress,
        )
        .await?;
    }
    let committed = journal
        .cas_committed
        .as_ref()
        .ok_or(PublishError::UnsupportedFormat)?;
    let object = match ctx
        .remote
        .bind_payload(&snapshot, committed, ctx.cancel)
        .await
    {
        Ok(object) => object,
        Err(error) => return Err(PublishError::Remote(error)),
    };
    save_journal(
        ctx.state,
        ctx.connection,
        entry.operation_id,
        &journal,
        TransferState::Succeeded,
    )
    .await?;

    ctx.state
        .transition_outbox(
            ctx.connection,
            entry.operation_id,
            OutboxTransition::PayloadReady { object_ref: object },
        )
        .await?;
    Ok(())
}

const CAPTURE_SNAPSHOT_ID: &str = "capture_snapshot_id";
const CAPTURE_SHA256: &str = "capture_sha256";
const CAPTURE_SOURCE_PATH: &str = "capture_source_path";

/// Loads the durable payload journal and, when the capture stopped between
/// evidence persistence and Ready, the exact snapshot registration it flushed.
async fn load_journal_with_capture(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
) -> Result<
    (
        PayloadCheckpoints,
        Option<SnapshotId>,
        Option<Sha256Digest>,
        Option<std::path::PathBuf>,
    ),
    PublishError,
> {
    let row = state
        .transfer(connection, transfer_id_for(operation))
        .await?;
    let Some(mut value) = row.and_then(|row| row.sdk_resume_json) else {
        return Ok((PayloadCheckpoints::default(), None, None, None));
    };
    let object = value
        .as_object_mut()
        .ok_or(PublishError::UnsupportedFormat)?;
    let snapshot = object
        .remove(CAPTURE_SNAPSHOT_ID)
        .map(|value| {
            value
                .as_str()
                .and_then(|value| value.parse::<SnapshotId>().ok())
                .ok_or(PublishError::UnsupportedFormat)
        })
        .transpose()?;
    let captured_sha256 = object
        .remove(CAPTURE_SHA256)
        .map(|value| {
            value
                .as_str()
                .and_then(|value| value.parse::<Sha256Digest>().ok())
                .ok_or(PublishError::UnsupportedFormat)
        })
        .transpose()?;
    let source_path = object
        .remove(CAPTURE_SOURCE_PATH)
        .map(|value| {
            value
                .as_str()
                .map(std::path::PathBuf::from)
                .ok_or(PublishError::UnsupportedFormat)
        })
        .transpose()?;
    Ok((
        serde_json::from_value(value).unwrap_or_default(),
        snapshot,
        captured_sha256,
        source_path,
    ))
}

/// Loads the durable payload journal of one operation.
pub async fn load_journal(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
) -> Result<PayloadCheckpoints, PublishError> {
    Ok(load_journal_with_capture(state, connection, operation)
        .await?
        .0)
}

async fn save_journal_document(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
    logical_bytes: u64,
    sdk_resume_json: serde_json::Value,
    transfer_state: TransferState,
) -> Result<(), PublishError> {
    let transfer_id = transfer_id_for(operation);
    let existing = state.transfer(connection, transfer_id).await?;
    let mut sdk_resume_json = sdk_resume_json;
    if let Some(previous) = existing
        .as_ref()
        .and_then(|row| row.sdk_resume_json.as_ref())
        .and_then(serde_json::Value::as_object)
    {
        let object = sdk_resume_json
            .as_object_mut()
            .ok_or(PublishError::UnsupportedFormat)?;
        for key in [CAPTURE_SNAPSHOT_ID, CAPTURE_SHA256, CAPTURE_SOURCE_PATH] {
            if !object.contains_key(key)
                && let Some(value) = previous.get(key)
            {
                object.insert(key.to_owned(), value.clone());
            }
        }
    }
    if existing.is_some() {
        state
            .update_transfer(
                connection,
                transfer_id,
                transfer_state,
                logical_bytes,
                0,
                Some(sdk_resume_json),
            )
            .await?;
    } else {
        state
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id,
                operation_id: Some(operation),
                direction: TransferDirection::Upload,
                version_id: None,
                range_start: None,
                range_end: None,
                state: transfer_state,
                sdk_resume_json: Some(sdk_resume_json),
                logical_bytes,
                wire_bytes: 0,
            })
            .await?;
    }
    Ok(())
}

/// Persists capture evidence and its exact flushed registration in one durable
/// journal write. Recovery can therefore finish that snapshot instead of
/// allocating a second capture against the staging budget.
pub(crate) async fn save_capture_journal(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
    snapshot_id: SnapshotId,
    captured_sha256: Sha256Digest,
    journal: &PayloadCheckpoints,
) -> Result<(), PublishError> {
    let mut sdk_resume_json =
        serde_json::to_value(journal).map_err(|_| PublishError::UnsupportedFormat)?;
    let object = sdk_resume_json
        .as_object_mut()
        .ok_or(PublishError::UnsupportedFormat)?;
    object.insert(
        CAPTURE_SNAPSHOT_ID.to_owned(),
        serde_json::Value::String(snapshot_id.to_string()),
    );
    object.insert(
        CAPTURE_SHA256.to_owned(),
        serde_json::Value::String(captured_sha256.to_string()),
    );
    save_journal_document(
        state,
        connection,
        operation,
        journal.capture.as_ref().map(|c| c.size).unwrap_or(0),
        sdk_resume_json,
        TransferState::InProgress,
    )
    .await
}

/// Persists the exact relative source path proved while reconstructing a
/// requeued action. The registry may still name the pre-rename source, so the
/// uploader must not rediscover its capture path from that mutable registry.
async fn save_capture_source(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
    path: &std::path::Path,
) -> Result<(), PublishError> {
    let existing = state
        .transfer(connection, transfer_id_for(operation))
        .await?;
    let mut sdk_resume_json = match existing
        .as_ref()
        .and_then(|row| row.sdk_resume_json.clone())
    {
        Some(value) => value,
        None => serde_json::to_value(PayloadCheckpoints::default())
            .map_err(|_| PublishError::UnsupportedFormat)?,
    };
    let path = path.to_str().ok_or(PublishError::UnsupportedFormat)?;
    sdk_resume_json
        .as_object_mut()
        .ok_or(PublishError::UnsupportedFormat)?
        .insert(
            CAPTURE_SOURCE_PATH.to_owned(),
            serde_json::Value::String(path.to_owned()),
        );
    save_journal_document(
        state,
        connection,
        operation,
        existing.map(|row| row.logical_bytes).unwrap_or(0),
        sdk_resume_json,
        TransferState::InProgress,
    )
    .await
}

/// Persists the durable payload journal before the next external boundary.
pub async fn save_journal(
    state: &hfdrive_state::AccountStore,
    connection: ConnectionId,
    operation: OperationId,
    journal: &PayloadCheckpoints,
    transfer_state: TransferState,
) -> Result<(), PublishError> {
    let sdk_resume_json =
        serde_json::to_value(journal).map_err(|_| PublishError::UnsupportedFormat)?;
    save_journal_document(
        state,
        connection,
        operation,
        journal.capture.as_ref().map(|c| c.size).unwrap_or(0),
        sdk_resume_json,
        transfer_state,
    )
    .await
}

// ---------------------------------------------------------------------------
// Workspace initialization
// ---------------------------------------------------------------------------

/// What one guarded explicit initialization established for the exact
/// persisted bootstrap identities.
#[derive(Debug)]
pub enum Initialization {
    /// The reviewed `HEAD` is committed under the persisted identities —
    /// created by this call or by an earlier interrupted dispatch of the very
    /// same bootstrap.
    Established,
    /// A different initializer's `HEAD` won the conditional create. The
    /// winner is carried for identity verification; nothing was replaced and
    /// joining it requires a fresh review.
    Raced {
        /// The winning state re-read for verification; `None` means it was
        /// absent at re-read time (unavailable, never a deletion).
        current: Option<HeadVersion>,
    },
    /// The conditional create's outcome is unknown. Re-driving with the same
    /// persisted identities resumes this exact bootstrap; no identity is ever
    /// minted again.
    Unknown,
}

/// The sole immutable catalog page that initialization may create for these
/// exact bound root/operation identities. Namespace observation uses the same
/// core initializer as the writer, so a different canonical page is retained
/// history or foreign data — never an invitation to publish a missing HEAD.
pub(crate) fn initial_catalog_page_digest(
    root_item_id: ItemId,
    operation: OperationId,
) -> Result<Sha256Digest, PublishError> {
    let (root, _) = hfdrive_core::catalog::initialize(root_item_id, operation)
        .map_err(|_| PublishError::UnsupportedFormat)?;
    Ok(root.digest())
}

/// Builds and executes the guarded initialization of a brand-new managed
/// prefix under the bootstrap identities persisted at preview time. The
/// candidate bytes are a pure function of those identities, so an interrupted
/// bootstrap re-drives byte-identical immutable records and never invents a
/// fresh identity. The `HEAD` is created only through its conditional create
/// (`If-None-Match: *`); a racing initializer is never overwritten.
pub(crate) async fn initialize_workspace<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    bootstrap: &crate::setup_namespace::BootstrapIds,
) -> Result<Initialization, PublishError> {
    let init_operation = bootstrap
        .operation()
        .map_err(|_| PublishError::UnsupportedFormat)?;
    let commit_id = bootstrap
        .commit()
        .map_err(|_| PublishError::UnsupportedFormat)?;
    let generation = bootstrap
        .generation()
        .map_err(|_| PublishError::UnsupportedFormat)?;
    let (root, publish_set) = hfdrive_core::catalog::initialize(ctx.root_item_id, init_operation)
        .map_err(|_| PublishError::UnsupportedFormat)?;
    let commit = CommitV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: ctx.workspace,
        commit_id,
        parent_commit_id: None,
        catalog_root: root.digest(),
        operation_ids: vec![init_operation],
        changes: Vec::new(),
        device_id: bootstrap
            .author_device()
            .map_err(|_| PublishError::UnsupportedFormat)?
            .ok_or(PublishError::UnsupportedFormat)?,
        created_at: bootstrap.created_at.clone(),
    };
    let head_v1 = HeadV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: ctx.workspace,
        root_item_id: ctx.root_item_id,
        commit_id,
        generation,
        required_features: format::required_features(),
    };
    // The candidate is durable before any external effect. A re-drive of the
    // same bootstrap finds the identical persisted row instead of minting a
    // second candidate.
    if ctx.state.commit(ctx.connection, commit_id).await?.is_none() {
        ctx.state
            .record_commit(CommitRecord {
                connection_id: ctx.connection,
                commit_id,
                parent_id: None,
                catalog_root: Some(root.digest()),
                operation_ids: vec![init_operation],
                status: CommitStatus::Candidate,
            })
            .await?;
    }
    let candidate = PublicationCandidate {
        head: head_v1.clone(),
        commit,
        versions: Vec::new(),
        catalog: publish_set,
        payloads: Vec::new(),
    };
    let outcome = ctx.remote.initialize(candidate, ctx.cancel).await?;
    // Only this bootstrap's exact committed bytes count as its completion;
    // every other `HEAD` is a racing winner and nothing is written over it.
    let own_committed = match &outcome {
        InitOutcome::Committed(_) => true,
        InitOutcome::AlreadyInitialized {
            current: Some(version),
        } => version.head == head_v1,
        _ => false,
    };
    if own_committed {
        ctx.state
            .set_commit_status(ctx.connection, commit_id, CommitStatus::Committed)
            .await?;
        let root_record = ItemRecord {
            item_id: ctx.root_item_id,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: init_operation,
            content_version_id: None,
            deleted: false,
            content_operation: init_operation,
            location_operation: init_operation,
            deletion_operation: None,
        };
        record_common_bases(ctx.state, ctx.connection, commit_id, &[root_record.clone()]).await?;
        ctx.state
            .upsert_item(registry_item(
                ctx.connection,
                &root_record,
                None,
                None,
                None,
            ))
            .await?;
        ctx.state
            .set_baseline(ctx.connection, BaselineKind::Applied, Some(commit_id))
            .await?;
    }
    Ok(match outcome {
        InitOutcome::Committed(_) => Initialization::Established,
        InitOutcome::AlreadyInitialized {
            current: Some(version),
        } if version.head == head_v1 => Initialization::Established,
        InitOutcome::AlreadyInitialized { current } => Initialization::Raced { current },
        InitOutcome::Ambiguous(_) => Initialization::Unknown,
    })
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// One item's location (parent and exact name spelling) in a namespace view.
type Locations = HashMap<ItemId, (Option<ItemId>, String)>;

/// The namespace in which a journaled action's **source** path resolves: the
/// expected/base namespace — the remembered base overlaid with this round's
/// local intents — because the source is what exists locally before apply.
fn source_locations(sources: &PlanSources, command_only_moves: &HashSet<OperationId>) -> Locations {
    let mut locations: Locations = sources
        .base
        .iter()
        .map(|item| (item.item_id, (item.parent_id, item.name.clone())))
        .collect();
    for intent in &sources.intents {
        // Exclude only the requested command operation. Another intent for
        // the same directory can be a genuine observed Explorer move and is
        // the actual physical location whose directory/child guards must bind.
        if command_only_moves.contains(&intent.operation_id) {
            continue;
        }
        apply_intent_location(&mut locations, intent);
    }
    locations
}

/// The namespace in which a journaled action's **target** path resolves: the
/// complete reconciled target namespace — the committed remote view overlaid
/// with the planned target operations — because the target is the reconciled
/// location, never an earlier base location.
fn target_locations(sources: &PlanSources, planned: &ReconcilePlan) -> Locations {
    let mut locations: Locations = sources
        .remote
        .iter()
        .map(|item| (item.item_id, (item.parent_id, item.name.clone())))
        .collect();
    for op in &planned.remote_ops {
        locations.insert(
            op.record.item_id,
            (op.record.parent_id, op.record.name.clone()),
        );
    }
    locations
}

/// Applies one local intent's location effect to an expected namespace.
/// Content-only intents leave location untouched; deletion keeps the last
/// location so removals still resolve the path they must clear.
fn apply_intent_location(locations: &mut Locations, intent: &hfdrive_core::reconcile::LocalIntent) {
    use hfdrive_core::reconcile::LocalChange;
    match &intent.change {
        LocalChange::Create {
            parent_id, name, ..
        }
        | LocalChange::Move { parent_id, name }
        | LocalChange::MoveAndContent {
            parent_id, name, ..
        } => {
            locations.insert(intent.item_id, (Some(*parent_id), name.clone()));
        }
        LocalChange::Delete | LocalChange::Content { .. } => {}
        LocalChange::Materialized { state } => {
            locations.insert(intent.item_id, (state.parent_id, state.name.clone()));
        }
    }
}

/// Resolves a directory command's physical source after a genuine Explorer
/// move. Ordinary rename expectations keep their own pre-move state; a command
/// queued after that move must instead use the observed location overlay for
/// the directory itself as well as for its children.
fn observed_source_action_path(
    locations: &Locations,
    state: &hfdrive_core::reconcile::ItemState,
) -> Option<std::path::PathBuf> {
    let (parent, name) = locations.get(&state.item_id)?;
    let mut observed = state.clone();
    observed.parent_id = *parent;
    observed.name = name.clone();
    action_path(locations, &observed)
}

/// Resolves an item's relative path, taking the item's own name and parent
/// from `state` (the action's expected/target state is authoritative for the
/// item itself) and its ancestors' locations from `locations`.
fn action_path(
    locations: &Locations,
    state: &hfdrive_core::reconcile::ItemState,
) -> Option<std::path::PathBuf> {
    let mut components = Vec::new();
    let mut name = state.name.clone();
    let mut parent = state.parent_id;
    let mut depth = 0;
    while let Some(parent_id) = parent {
        if depth > 512 {
            return None;
        }
        components.push(name);
        let (grandparent, parent_name) = locations.get(&parent_id)?;
        name = parent_name.clone();
        parent = *grandparent;
        depth += 1;
    }
    components.reverse();
    let mut path = std::path::PathBuf::new();
    for component in components {
        path.push(component);
    }
    Some(path)
}

/// The items whose ordinary claim restates a committed content binding at a
/// path holding no local object. A path with a pending `RenameCleanup` is
/// excluded: its unchanged old Hub key is only awaiting manual removal, not a
/// current claim. A freshly observed recreation is excluded too; ordinary
/// import has already assigned that new object a distinct identity. Remaining
/// claims materialize locally without rewriting their ordinary keys, and any
/// reconstructed catalog level keeps the committed content binding verbatim.
async fn preserved_claims<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    committed: &CatalogView,
    ordinary: &mut ordinary_work::OrdinaryOverlay,
    writable: bool,
) -> Result<std::collections::HashSet<ItemId>, PublishError> {
    use hfdrive_core::path_agreement::{AgreedState, TransitionKind};

    let mut preserved = std::collections::HashSet::new();
    if !writable {
        return Ok(preserved);
    }
    let locations: Locations = committed
        .iter()
        .map(|item| (item.item_id, (item.parent_id, item.name.clone())))
        .collect();
    let mut after = None;
    loop {
        let page = ctx
            .state
            .list_path_agreements(ctx.connection, after, 200)
            .await?;
        let end = page.len() < 200;
        for row in page {
            after = Some(row.row.path_hash.clone());
            let work = ordinary_agreement::decode_work(&row)?;
            // An unchanged old name awaiting manual rename cleanup is not a
            // current catalog claim. Moving the same item ID back would undo
            // the committed rename and manufacture a second local copy. A
            // genuinely recreated name has already been freshly observed by
            // collect_ordinary and imported under a distinct identity; its
            // adopted operation, never this synthetic claim, owns the path.
            if work
                .record
                .pending
                .as_ref()
                .is_some_and(|pending| pending.kind == TransitionKind::RenameCleanup)
                || ordinary.adopted.contains_key(&work.record.path)
            {
                continue;
            }
            let AgreedState::Present(content) = work.record.agreed else {
                continue;
            };
            // A historical agreement is not positive evidence that this old
            // Hub name still exists. In particular, cleanup may have observed
            // its removal after inventory. Reconstruct only from this round's
            // matching presence guard; an observed absence (or no fresh proof)
            // leaves the old path absent and settles on later rounds.
            let freshly_present = ordinary
                .guards
                .get(&work.record.path)
                .and_then(Option::as_ref)
                .is_some_and(|proof| proof.size == content.size && proof.sha256 == content.sha256);
            if !freshly_present {
                continue;
            }
            if ordinary
                .ops
                .iter()
                .any(|op| op.record.item_id == content.item_id)
            {
                continue;
            }
            let Some(state) = committed
                .get(content.item_id)
                .filter(|state| !state.deleted)
            else {
                continue;
            };
            if state.content_version_id != Some(content.version_id) {
                continue;
            }
            let Some(item_path) = action_path(&locations, state) else {
                continue;
            };
            let claim_path = std::path::PathBuf::from(work.record.path.as_str());
            if item_path == claim_path
                || std::fs::symlink_metadata(ctx.root.join(&claim_path)).is_ok()
            {
                continue;
            }
            // One claimed level per component of the claimed path; the
            // levels' items are the claim's own committed ancestry.
            let components: Vec<&str> = work.record.path.as_str().split('/').collect();
            let mut chain = Vec::new();
            let mut current = Some(state.clone());
            while let Some(item) = current {
                chain.push(item.clone());
                current = match item.parent_id {
                    Some(parent) => committed
                        .get(parent)
                        .filter(|parent| !parent.deleted && parent.parent_id.is_some())
                        .cloned(),
                    None => None,
                };
            }
            if chain.len() != components.len() {
                continue;
            }
            let mut parent_id = Some(ctx.root_item_id);
            let mut recreated = false;
            for (level, name) in components.iter().enumerate() {
                let item = &chain[components.len() - 1 - level];
                if item.parent_id != parent_id || item.name != *name {
                    let revision = OperationId::new();
                    ordinary.ops.push(hfdrive_core::reconcile::RemoteOp {
                        record: ItemRecord {
                            item_id: item.item_id,
                            parent_id,
                            name: (*name).to_owned(),
                            kind: item.kind,
                            item_revision: revision,
                            content_version_id: item.content_version_id,
                            deleted: false,
                            content_operation: item.content_operation,
                            location_operation: revision,
                            deletion_operation: None,
                        },
                        change: format::ChangeKind::Location,
                        old_revision: Some(item.item_revision),
                    });
                    recreated = true;
                }
                preserved.insert(item.item_id);
                parent_id = Some(item.item_id);
            }
            if recreated {
                ordinary
                    .adopted
                    .insert(work.record.path.clone(), (content.size, content.sha256));
            }
        }
        if end {
            break;
        }
    }
    Ok(preserved)
}

/// Resolves an item's current relative path from the durable registry.
async fn item_path<R: RemoteOps>(
    ctx: &RoundContext<'_, R>,
    item_id: ItemId,
) -> Option<std::path::PathBuf> {
    let mut components = Vec::new();
    let mut current = Some(item_id);
    let mut depth = 0;
    while let Some(id) = current {
        if depth > 512 {
            return None;
        }
        let item = ctx.state.item(ctx.connection, id).await.ok()??;
        if item.parent_id.is_none() {
            break;
        }
        components.push(item.name.clone());
        current = item.parent_id;
        depth += 1;
    }
    components.reverse();
    let mut path = std::path::PathBuf::new();
    for component in components {
        path.push(component);
    }
    Some(path)
}


fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_100ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64 / 100 + 116_444_736_000_000_000)
        .unwrap_or(116_444_736_000_000_000)
}

/// Re-exported planning helper used by the controller.
pub use plan::ready_to_plan;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::sync::test_support::{
        HeadOnlyRemote, MemoryRemote, committed_catalog, connection_fixture,
        version_content_metadata,
    };

    type PublicationMarker = fn(
        &std::path::Path,
        &hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        &CaptureEvidence,
        u64,
        u64,
    ) -> Result<Option<i64>, &'static str>;

    type IdentityReader = fn(
        &std::path::Path,
        Option<WorkspaceId>,
    ) -> Result<
        Option<hfdrive_windows::cfapi::identity::PlaceholderIdentity>,
        hfdrive_windows::cfapi::CfError,
    >;

    type PlaceholderUpdater = fn(
        &std::path::Path,
        &hfdrive_windows::cfapi::ops::UpdateSpec,
        &hfdrive_windows::filesystem::volume::FileState,
    )
        -> Result<hfdrive_windows::cfapi::ops::GuardOutcome, &'static str>;

    type PlaceholderCreator =
        fn(
            &std::path::Path,
            &[hfdrive_windows::cfapi::ops::PlaceholderCreate],
        ) -> Result<Vec<hfdrive_windows::cfapi::ops::PlaceholderOutcome>, &'static str>;

    /// One armed checked placeholder creation: the exact native call inputs
    /// knowable before planning (base directory, workspace, kind and the
    /// preserved payload's display size), optionally the exact placeholder
    /// identity the test already knows. Armed expectations are claimed in
    /// order, so a parent/child pair proves the parents-first creation order;
    /// every claimed creation is recorded in [`CREATED_PLACEHOLDERS`] so the
    /// test proves the planner-minted name and identity after the round.
    struct ExpectedCreation {
        base: std::path::PathBuf,
        workspace: WorkspaceId,
        size: u64,
        directory: bool,
        identity: Option<hfdrive_windows::cfapi::identity::PlaceholderIdentity>,
    }

    thread_local! {
        static MARK_TARGET: std::cell::RefCell<Option<(
            std::path::PathBuf, hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        )>> = const { std::cell::RefCell::new(None) };
        static CONVERTED_TARGET: std::cell::RefCell<Option<(
            std::path::PathBuf, hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        )>> = const { std::cell::RefCell::new(None) };
        static FAIL_PUBLICATION_MARK: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        static UPDATE_TARGET: std::cell::RefCell<Option<(
            std::path::PathBuf,
            hfdrive_windows::cfapi::identity::PlaceholderIdentity,
            hfdrive_windows::filesystem::volume::FileState,
        )>> = const { std::cell::RefCell::new(None) };
        static UPDATE_CAPTURE_TARGET: std::cell::RefCell<Option<(
            std::path::PathBuf,
            hfdrive_windows::filesystem::volume::FileState,
        )>> = const { std::cell::RefCell::new(None) };
        static CAPTURED_UPDATE_IDENTITY: std::cell::RefCell<
            Option<hfdrive_windows::cfapi::identity::PlaceholderIdentity>,
        > = const { std::cell::RefCell::new(None) };
        static UPDATE_CAPTURE_BYTES: std::cell::RefCell<Option<Vec<u8>>> =
            const { std::cell::RefCell::new(None) };
        static CREATE_TARGET: std::cell::RefCell<Vec<ExpectedCreation>> =
            const { std::cell::RefCell::new(Vec::new()) };
        static CREATED_PLACEHOLDERS: std::cell::RefCell<
            Vec<(String, hfdrive_windows::cfapi::identity::PlaceholderIdentity)>,
        > = const { std::cell::RefCell::new(Vec::new()) };
        static BEFORE_ORDINARY_PUBLICATION: std::cell::RefCell<
            Option<Box<dyn FnOnce()>>,
        > = const { std::cell::RefCell::new(None) };
        static INTERRUPT_AFTER_RECOVERY: std::cell::RefCell<Option<OperationId>> =
            const { std::cell::RefCell::new(None) };
        static AFTER_POST_RENAME_EVIDENCE: std::cell::RefCell<
            Option<Box<dyn FnOnce()>>,
        > = const { std::cell::RefCell::new(None) };
        static ACTION_PROOF_QUERIES: std::cell::Cell<usize> =
            const { std::cell::Cell::new(0) };
    }

    pub(super) fn note_action_proof_query() {
        ACTION_PROOF_QUERIES.with(|queries| queries.set(queries.get() + 1));
    }

    fn take_action_proof_queries() -> usize {
        ACTION_PROOF_QUERIES.with(|queries| queries.take())
    }

    /// Runs after the actual post-rename USN is durable and before the paired
    /// placeholder update. Tests can arm the exact live guard or prove that a
    /// destination edit in this window is refused rather than invalidated.
    pub(super) fn after_post_rename_evidence() {
        if let Some(hook) = AFTER_POST_RENAME_EVIDENCE.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }

    pub(super) fn after_recovery_entry(operation: OperationId) -> Result<(), PublishError> {
        let interrupted = INTERRUPT_AFTER_RECOVERY.with(|slot| {
            let matches = { slot.borrow().as_ref() == Some(&operation) };
            if matches {
                let _ = slot.borrow_mut().take();
            }
            matches
        });
        if interrupted {
            Err(PublishError::LocalApply(
                "the candidate recovery was interrupted",
            ))
        } else {
            Ok(())
        }
    }

    /// One-shot deterministic Hub mutation after inventory and before the
    /// ordinary publish/cleanup pass. Production has no hook or filesystem
    /// side effect here; the test owns the exact racing removal.
    pub(super) fn before_ordinary_publication() {
        if let Some(hook) = BEFORE_ORDINARY_PUBLICATION.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }

    // This boundary checks the exact native call inputs without registering a
    // CFAPI root. Capture, journal, rename and completion use their real paths;
    // this is not a native in-sync acceptance test.
    pub(super) fn publication_marker(native: PublicationMarker) -> PublicationMarker {
        if CONVERTED_TARGET.with(|target| target.borrow().is_some()) {
            already_converted_publication_marker
        } else if MARK_TARGET.with(|target| target.borrow().is_some()) {
            checked_publication_marker
        } else {
            native
        }
    }

    pub(super) fn identity_reader(native: IdentityReader) -> IdentityReader {
        if CONVERTED_TARGET.with(|target| target.borrow().is_some()) {
            converted_identity_reader
        } else {
            native
        }
    }

    fn already_converted_publication_marker(
        path: &std::path::Path,
        identity: &hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        _evidence: &CaptureEvidence,
        generation: u64,
        expected_generation: u64,
    ) -> Result<Option<i64>, &'static str> {
        CONVERTED_TARGET.with(|target| {
            let expected = target.borrow();
            let (expected_path, expected_identity) = expected.as_ref().unwrap();
            assert_eq!(path, expected_path);
            assert_eq!(identity, expected_identity);
        });
        assert_eq!(generation, expected_generation);
        // The conversion's selected HFDR identity is present, but the strict
        // pre-conversion USN guard can no longer match. The recovery proof
        // below, not a second conversion, must finish the cursor update.
        Ok(None)
    }

    fn converted_identity_reader(
        path: &std::path::Path,
        workspace: Option<WorkspaceId>,
    ) -> Result<
        Option<hfdrive_windows::cfapi::identity::PlaceholderIdentity>,
        hfdrive_windows::cfapi::CfError,
    > {
        CONVERTED_TARGET.with(|target| {
            let expected = target.borrow();
            let (expected_path, identity) = expected.as_ref().unwrap();
            assert_eq!(path, expected_path);
            assert_eq!(workspace, Some(identity.workspace));
            Ok(Some(*identity))
        })
    }

    // Like the publication marker, this checks the native call's exact
    // inputs. Journal binding, the ancestor rename and guarded dispatch are
    // real; this deterministic test is not native CFAPI acceptance.
    pub(super) fn placeholder_updater(native: PlaceholderUpdater) -> PlaceholderUpdater {
        if UPDATE_CAPTURE_TARGET.with(|target| target.borrow().is_some()) {
            capturing_placeholder_updater
        } else if UPDATE_TARGET.with(|target| target.borrow().is_some()) {
            checked_placeholder_updater
        } else {
            native
        }
    }

    fn capturing_placeholder_updater(
        path: &std::path::Path,
        spec: &hfdrive_windows::cfapi::ops::UpdateSpec,
        expected: &hfdrive_windows::filesystem::volume::FileState,
    ) -> Result<hfdrive_windows::cfapi::ops::GuardOutcome, &'static str> {
        let (target, original) = UPDATE_CAPTURE_TARGET
            .with(|target| target.borrow_mut().take().expect("an armed update capture"));
        assert_eq!(path, target);
        assert_eq!(
            expected, &original,
            "ancestor relocation cannot weaken the child's guard"
        );
        assert_eq!(
            &hfdrive_windows::filesystem::volume::query_file_state(path).unwrap(),
            expected
        );
        CAPTURED_UPDATE_IDENTITY.with(|identity| *identity.borrow_mut() = Some(spec.identity));
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            if let Some(bytes) = bytes.borrow_mut().take() {
                std::fs::write(path, bytes).expect("the peer placeholder bytes are applied");
            }
        });
        let usn = hfdrive_windows::filesystem::volume::query_file_state(path)
            .expect("the updated stand-in is inspectable")
            .usn;
        Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { usn })
    }

    fn checked_placeholder_updater(
        path: &std::path::Path,
        spec: &hfdrive_windows::cfapi::ops::UpdateSpec,
        expected: &hfdrive_windows::filesystem::volume::FileState,
    ) -> Result<hfdrive_windows::cfapi::ops::GuardOutcome, &'static str> {
        let (target, identity, original) =
            UPDATE_TARGET.with(|target| target.borrow_mut().take().unwrap());
        assert_eq!(path, target);
        assert_eq!(spec.identity, identity);
        assert_eq!(
            expected, &original,
            "ancestor relocation cannot weaken the child's guard"
        );
        assert_eq!(
            &hfdrive_windows::filesystem::volume::query_file_state(path).unwrap(),
            expected
        );
        Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { usn: expected.usn })
    }

    // Placeholder creation runs on the same unregistered-CFAPI boundary: the
    // ordinary suite never registers a sync root and a real
    // `CfCreatePlaceholders` only runs under one. This checks the exact native
    // call inputs and materializes a plain stand-in at the created path; the
    // planner-minted copy name and item id are proved against the committed
    // conflict copy after the round. This is not a native acceptance test.
    pub(super) fn placeholder_creator(native: PlaceholderCreator) -> PlaceholderCreator {
        if CREATE_TARGET.with(|expectation| !expectation.borrow().is_empty()) {
            checked_placeholder_creator
        } else {
            native
        }
    }

    fn checked_placeholder_creator(
        base: &std::path::Path,
        creates: &[hfdrive_windows::cfapi::ops::PlaceholderCreate],
    ) -> Result<Vec<hfdrive_windows::cfapi::ops::PlaceholderOutcome>, &'static str> {
        let created_usn = CREATE_TARGET.with(|expectation| {
            // Armed expectations are claimed and retired in order: a parent
            // placeholder must be created before the child it hosts, and the
            // child is checked against its own armed parent directory, never
            // against the parent placeholder's own base.
            let mut armed = expectation.borrow_mut();
            assert!(!armed.is_empty(), "an armed checked placeholder creation");
            let expected = armed.remove(0);
            assert_eq!(base, expected.base);
            assert_eq!(
                creates.len(),
                1,
                "one create action carries one placeholder"
            );
            let create = &creates[0];
            assert!(create.mark_in_sync);
            assert!(
                !create.name.is_empty()
                    && create.name != "."
                    && create.name != ".."
                    && !create.name.contains('/')
                    && !create.name.contains('\\'),
                "a placeholder name is a single final component",
            );
            assert_eq!(create.identity.workspace, expected.workspace);
            assert_eq!(create.identity.is_directory(), expected.directory);
            if let Some(identity) = &expected.identity {
                assert_eq!(
                    create.identity, *identity,
                    "the placeholder carries its exact expected identity"
                );
            }
            assert_eq!(
                create.metadata,
                apply::metadata_spec(
                    expected.size,
                    create.metadata.last_write_time_100ns,
                    expected.directory
                ),
                "the placeholder declares the preserved payload's display metadata",
            );
            let path = base.join(&create.name);
            if std::fs::symlink_metadata(&path).is_ok() {
                return None;
            }
            if expected.directory {
                std::fs::create_dir(&path).expect("the placeholder stand-in is created");
            } else {
                std::fs::write(&path, b"").expect("the placeholder stand-in is created");
            }
            let usn = hfdrive_windows::filesystem::volume::query_file_state(&path)
                .expect("the created stand-in is inspectable")
                .usn
                .expect("the created stand-in has a known USN");
            CREATED_PLACEHOLDERS.with(|created| {
                created
                    .borrow_mut()
                    .push((create.name.clone(), create.identity))
            });
            Some(usn)
        });
        let Some(usn) = created_usn else {
            return Ok(creates
                .iter()
                .map(|create| {
                    let live = hfdrive_windows::filesystem::volume::query_file_state(
                        &base.join(&create.name),
                    )
                    .expect("the existing occupant is inspectable");
                    hfdrive_windows::cfapi::ops::PlaceholderOutcome {
                        name: create.name.clone(),
                        outcome:
                            hfdrive_windows::cfapi::ops::PlaceholderRequestOutcome::AlreadyExists {
                                state: hfdrive_windows::filesystem::volume::placeholder_state(
                                    live.identity.attributes,
                                    live.identity.reparse_tag,
                                ),
                            },
                    }
                })
                .collect());
        };
        Ok(creates
            .iter()
            .map(|create| hfdrive_windows::cfapi::ops::PlaceholderOutcome {
                name: create.name.clone(),
                outcome: hfdrive_windows::cfapi::ops::PlaceholderRequestOutcome::Created { usn },
            })
            .collect())
    }

    fn checked_publication_marker(
        path: &std::path::Path,
        identity: &hfdrive_windows::cfapi::identity::PlaceholderIdentity,
        evidence: &CaptureEvidence,
        generation: u64,
        expected_generation: u64,
    ) -> Result<Option<i64>, &'static str> {
        let (target, expected_identity) =
            MARK_TARGET.with(|target| target.borrow_mut().take().unwrap());
        assert_eq!(path, target);
        assert_eq!(identity, &expected_identity);
        assert_eq!(generation, expected_generation);
        let live = hfdrive_windows::filesystem::volume::query_file_state(path).unwrap();
        assert_eq!(
            evidence.volume_serial_number,
            live.identity.volume_serial_number
        );
        assert_eq!(evidence.file_id, live.identity.file_id);
        assert_eq!(evidence.size, live.size);
        assert_eq!(evidence.last_write_time_100ns, live.last_write_time_100ns);
        assert_eq!(evidence.usn, live.usn);
        if FAIL_PUBLICATION_MARK.with(|fail| fail.replace(false)) {
            return Err("the publication conversion was interrupted");
        }
        Ok(Some(
            live.usn
                .expect("the strict native mark needs a known target USN"),
        ))
    }

    fn item_record(
        item_id: ItemId,
        parent_id: Option<ItemId>,
        name: &str,
        kind: ItemKind,
        content_version_id: Option<VersionId>,
        revision: OperationId,
    ) -> ItemRecord {
        ItemRecord {
            item_id,
            parent_id,
            name: name.to_owned(),
            kind,
            item_revision: revision,
            content_version_id,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        }
    }

    /// View state for a test record: file payloads derive their identity from
    /// the bound version, so equal versions mean equal content everywhere.
    fn item_state(record: &ItemRecord) -> hfdrive_core::reconcile::ItemState {
        use hfdrive_core::storage::Sha256Digest;
        let (sha256, size) = match record.content_version_id {
            Some(version) => (Some(Sha256Digest::of(version.as_bytes())), Some(4)),
            None => (None, None),
        };
        hfdrive_core::reconcile::ItemState::from_record(record, sha256, size).unwrap()
    }

    fn rel(components: &[&str]) -> std::path::PathBuf {
        let mut path = std::path::PathBuf::new();
        for component in components {
            path.push(component);
        }
        path
    }

    fn head_record(workspace: WorkspaceId, root_item: ItemId, commit_id: CommitId) -> HeadV1 {
        HeadV1 {
            format: format::FORMAT_NAME.to_owned(),
            schema_version: format::SCHEMA_VERSION,
            workspace_id: workspace,
            root_item_id: root_item,
            commit_id,
            generation: GenerationId::new(),
            required_features: format::required_features(),
        }
    }

    fn commit_record(
        workspace: WorkspaceId,
        commit_id: CommitId,
        catalog_root: hfdrive_core::storage::Sha256Digest,
    ) -> CommitV1 {
        CommitV1 {
            format: format::FORMAT_NAME.to_owned(),
            schema_version: format::SCHEMA_VERSION,
            workspace_id: workspace,
            commit_id,
            parent_commit_id: Some(CommitId::new()),
            catalog_root,
            operation_ids: vec![OperationId::new()],
            changes: Vec::new(),
            device_id: DeviceId::new(),
            created_at: "2026-11-17T00:00:00Z".to_owned(),
        }
    }

    fn planned_round(
        workspace: WorkspaceId,
        remote_ops: Vec<hfdrive_core::reconcile::RemoteOp>,
    ) -> PlannedRound {
        let plan = ReconcilePlan {
            workspace_id: workspace,
            mode: ReconcileMode::Writable,
            remote_ops,
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: Vec::new(),
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        PlannedRound {
            plan,
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        }
    }

    fn create_op(record: ItemRecord) -> hfdrive_core::reconcile::RemoteOp {
        hfdrive_core::reconcile::RemoteOp {
            record,
            change: format::ChangeKind::Create,
            old_revision: None,
        }
    }

    fn round_context<'a, R: RemoteOps>(
        fixture: &'a crate::sync::test_support::TestConnection,
        remote: &'a R,
        scheduler: &'a crate::scheduler::Scheduler,
        cancel: &'a CancellationToken,
        echo: &'a tokio::sync::Mutex<crate::sync::observe::EchoTable>,
    ) -> RoundContext<'a, R> {
        RoundContext {
            state: &fixture.account,
            remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: DeviceId::new(),
            mode: ReconcileMode::Writable,
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            recovery_dir: fixture.directory.path(),
            scheduler,
            echo,
            plan_cache: &fixture.plan_cache,
            cancel,
        }
    }

    /// Compares the sealed common base with the catalog of the exact candidate
    /// dispatched by `run_round`, never with a test-constructed overlay.
    async fn sealed_matches_candidate<R: RemoteOps>(
        ctx: &RoundContext<'_, R>,
        candidate: &PublicationCandidate,
    ) -> Arc<CatalogView> {
        let head = RemoteHead {
            head: candidate.head.clone(),
            etag: None,
        };
        let catalog_root = catalog_root_of(ctx, &head).await.unwrap();
        let cache = PlanCache::default();
        let (_, actual) = cache
            .load(
                ctx.state,
                ctx.remote,
                RemoteViewKey {
                    connection: ctx.connection,
                    workspace: ctx.workspace,
                    commit: candidate.commit.commit_id,
                    catalog_root,
                },
                None,
                ctx.cancel,
            )
            .await
            .unwrap();
        let expected: BTreeMap<ItemId, ItemRecord> = actual
            .iter()
            .map(|state| (state.item_id, state.to_record()))
            .collect();
        let sealed: BTreeMap<ItemId, ItemRecord> = ctx
            .state
            .list_common_bases(ctx.connection, candidate.commit.commit_id)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                (record.item_id, record)
            })
            .collect();
        assert_eq!(
            sealed, expected,
            "the sealed records are the actual dispatched candidate"
        );
        actual
    }

    /// Seeds one excluded subtree of ordinary additions. This supplies real
    /// commit-boundary filler without executing hundreds of unrelated local
    /// placeholders; the contested root file remains fully materializable.
    async fn seed_excluded_bulk(
        fixture: &crate::sync::test_support::TestConnection,
        remote: &MemoryRemote,
        file_count: usize,
    ) {
        let bulk_path = hfdrive_core::storage::OrdinaryPath::new("bulk".to_owned()).unwrap();
        let bulk_id = crate::sync::ordinary::ordinary_item_id(fixture.workspace, &bulk_path);
        let bulk = item_record(
            bulk_id,
            Some(fixture.root_item),
            "bulk",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let mut records = vec![bulk];
        for index in 0..file_count {
            let name = format!("f-{index:04}.bin");
            let key = format!("bulk/{name}");
            let path = hfdrive_core::storage::OrdinaryPath::new(key.clone()).unwrap();
            let item = item_record(
                crate::sync::ordinary::ordinary_item_id(fixture.workspace, &path),
                Some(bulk_id),
                &name,
                ItemKind::File,
                Some(VersionId::new()),
                OperationId::new(),
            );
            remote.seed(&key, b"fill", Some("2026-12-03T08:00:00Z"));
            records.push(item);
        }
        let rows = records
            .iter()
            .map(|record| {
                let state = match record.kind {
                    ItemKind::Directory => item_state(record),
                    ItemKind::File => hfdrive_core::reconcile::ItemState::from_record(
                        record,
                        Some(hfdrive_core::storage::Sha256Digest::of(b"fill")),
                        Some(4),
                    )
                    .unwrap(),
                };
                plan::target_registry_item(fixture.connection, &state, &[])
            })
            .collect();
        fixture.account.upsert_items(rows).await.unwrap();
        assert!(
            fixture
                .account
                .set_subtree_excluded(fixture.connection, bulk_id, true)
                .await
                .unwrap()
        );
    }

    fn persisted_bootstrap() -> crate::setup_namespace::BootstrapIds {
        crate::setup_namespace::BootstrapIds {
            operation_id: *OperationId::new().as_uuid(),
            commit_id: *CommitId::new().as_uuid(),
            generation_id: *GenerationId::new().as_uuid(),
            probe_run_id: *GenerationId::new().as_uuid(),
            author_device_id: Some(*DeviceId::new().as_uuid()),
            created_at: "2026-12-03T00:00:00Z".to_owned(),
        }
    }

    fn initialization_evidence(
        ids: &crate::setup_namespace::BootstrapIds,
    ) -> hfdrive_publication::coordinator::PublicationEvidence {
        hfdrive_publication::coordinator::PublicationEvidence {
            candidate_commit: ids.commit().unwrap(),
            head_generation: ids.generation().unwrap(),
            operation_ids: vec![ids.operation().unwrap()],
            head_bytes_sha256: hfdrive_core::storage::Sha256Digest::of(b"head"),
            records: Vec::new(),
            uploads: Vec::new(),
            payloads: Vec::new(),
        }
    }

    #[tokio::test]
    async fn interrupted_initialization_reuses_identical_candidate_bytes_on_another_device() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ids = persisted_bootstrap();
        remote
            .initializations
            .lock()
            .unwrap()
            .push_back(InitOutcome::Committed(initialization_evidence(&ids)));
        let mut context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let author = ids.author_device().unwrap().unwrap();
        context.device_id = DeviceId::new();
        assert_ne!(context.device_id, author);
        assert!(matches!(
            initialize_workspace(&context, &ids).await.unwrap(),
            Initialization::Established
        ));

        let first_head = remote.initialization_candidates.lock().unwrap()[0]
            .head
            .clone();
        // Device B completes A's interrupted initialization. Its runtime ID
        // must not leak into the immutable commit A already named.
        context.device_id = DeviceId::new();
        assert_ne!(context.device_id, author);
        remote
            .initializations
            .lock()
            .unwrap()
            .push_back(InitOutcome::AlreadyInitialized {
                current: Some(HeadVersion {
                    head: first_head,
                    etag: hfdrive_publication::OpaqueEtag::new("\"winner\"".to_owned()).unwrap(),
                }),
            });
        assert!(matches!(
            initialize_workspace(&context, &ids).await.unwrap(),
            Initialization::Established
        ));

        let candidates = remote.initialization_candidates.lock().unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].head, candidates[1].head);
        assert_eq!(candidates[0].commit.device_id, author);
        assert_eq!(candidates[1].commit.device_id, author);
        assert_eq!(
            format::to_commit_bytes(&candidates[0].commit).unwrap(),
            format::to_commit_bytes(&candidates[1].commit).unwrap()
        );
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(ids.commit().unwrap())
        );
        drop(candidates);
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn authorless_initialization_is_refused_without_candidate_or_remote_effects() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let mut ids = persisted_bootstrap();
        ids.author_device_id = None;
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(matches!(
            initialize_workspace(&context, &ids).await,
            Err(PublishError::UnsupportedFormat)
        ));
        assert!(remote.initialization_candidates.lock().unwrap().is_empty());
        assert!(remote.initializations.lock().unwrap().is_empty());
        assert!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit
                .is_none()
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn initialization_race_returns_the_verified_winner_without_advancing_base() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ids = persisted_bootstrap();
        let winner = head_record(fixture.workspace, fixture.root_item, CommitId::new());
        remote
            .initializations
            .lock()
            .unwrap()
            .push_back(InitOutcome::AlreadyInitialized {
                current: Some(HeadVersion {
                    head: winner.clone(),
                    etag: hfdrive_publication::OpaqueEtag::new("\"winner\"".to_owned()).unwrap(),
                }),
            });
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let outcome = initialize_workspace(&context, &ids).await.unwrap();
        assert!(matches!(
            outcome,
            Initialization::Raced { current: Some(current) } if current.head == winner
        ));
        assert!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit
                .is_none()
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ambiguous_initialization_stays_unknown_without_advancing_base() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ids = persisted_bootstrap();
        remote
            .initializations
            .lock()
            .unwrap()
            .push_back(InitOutcome::Ambiguous(initialization_evidence(&ids)));
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(matches!(
            initialize_workspace(&context, &ids).await.unwrap(),
            Initialization::Unknown
        ));
        assert!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit
                .is_none()
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_first_attach_collision_does_not_block_peer_materialization() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::read_only(16, 4);
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let collision = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "occupied.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let peer = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "peer.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let (metadata, _catalog_root, head) = committed_catalog(
            fixture.workspace,
            CommitId::new(),
            &[root, collision.clone(), peer.clone()],
        )
        .await;
        remote.serve_catalog(head, metadata);
        remote.seed("occupied.txt", b"peer", Some("2026-12-04T00:00:00Z"));
        remote.seed("peer.txt", b"peer", Some("2026-12-04T00:00:00Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        for item in [&collision, &peer] {
            let path = hfdrive_core::storage::OrdinaryPath::new(item.name.clone()).unwrap();
            remote.seed_present_agreement(
                &path,
                binding.clone(),
                item.item_id,
                item.content_version_id.unwrap(),
                item.item_revision,
            );
        }
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&collision),
                &[],
            ))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("occupied.txt"), b"local").unwrap();
        let action = fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id: ActionId::new(),
                item_id: Some(collision.item_id),
                kind: StateActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: Some(0),
                expected_usn: None,
                old_version: None,
                new_version: collision.content_version_id,
                source_path: Some("occupied.txt".into()),
                target_path: Some("occupied.txt".into()),
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = RoundContext {
            state: &fixture.account,
            remote: &remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: DeviceId::new(),
            mode: ReconcileMode::ReadOnly,
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            recovery_dir: fixture.directory.path(),
            scheduler: &scheduler,
            echo: &echo,
            plan_cache: &fixture.plan_cache,
            cancel: &cancel,
        };
        assert!(record_requeued_intent(&context, &action).await.unwrap());
        let replacement = OperationId::from_uuid(*action.action_id.as_uuid()).unwrap();
        let unbound = fixture
            .account
            .outbox_entry(fixture.connection, replacement)
            .await
            .unwrap()
            .unwrap();
        assert!(unbound.object_ref.is_none());
        assert_ne!(unbound.item_id, Some(collision.item_id));

        // The unresolved collision is blocked before another native create;
        // only the unrelated peer addition is dispatched and materialized.
        CREATE_TARGET.with(|expectation| {
            assert!(expectation.borrow().is_empty());
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: 4,
                directory: false,
                identity: Some(apply::file_identity(
                    fixture.workspace,
                    peer.item_id,
                    peer.content_version_id.unwrap(),
                )),
            });
        });
        CREATED_PLACEHOLDERS.with(|created| assert!(created.borrow().is_empty()));
        let outcome = run_round(&context, false).await.unwrap();
        assert_eq!(outcome.applied_local_actions, 1);
        assert!(fixture.root.join("peer.txt").exists());
        assert_eq!(
            std::fs::read(fixture.root.join("occupied.txt")).unwrap(),
            b"local"
        );
        let created =
            CREATED_PLACEHOLDERS.with(|created| std::mem::take(&mut *created.borrow_mut()));
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].0, "peer.txt");
        assert_eq!(
            created[0].1,
            apply::file_identity(
                fixture.workspace,
                peer.item_id,
                peer.content_version_id.unwrap()
            )
        );
        assert!(CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()));
        assert_eq!(
            remote.write_count(),
            0,
            "read-only recovery dispatches no writes"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn first_attach_seals_existing_head_as_common_base() {
        let fixture = connection_fixture().await;
        let head = CommitId::new();
        let revision = OperationId::new();
        let records = [item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        )];
        let (remote, _) = HeadOnlyRemote::catalog(fixture.workspace, head, &records).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit
                .is_none()
        );

        let outcome = run_round(&context, true).await.unwrap();

        assert!(!outcome.needs_initialize);
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(head)
        );
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, head)
                .await
                .unwrap()
                .len(),
            1
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    /// After the first attach seals an unchanged head, the verified complete
    /// remote becomes the cached sealed base: the next unchanged round rereads
    /// not one sealed row or version — only `HEAD` itself. A rebuilt base
    /// would resolve every sealed file row's version record again.
    #[tokio::test]
    async fn unchanged_head_sealing_never_rereads_rows_or_versions_next_round() {
        let fixture = connection_fixture().await;
        let head = CommitId::new();
        let revision = OperationId::new();
        let records = [
            item_record(
                fixture.root_item,
                None,
                "",
                ItemKind::Directory,
                None,
                revision,
            ),
            item_record(
                ItemId::new(),
                Some(fixture.root_item),
                "file.bin",
                ItemKind::File,
                Some(VersionId::new()),
                revision,
            ),
        ];
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, head, &records).await;
        // Excluding the file's local materialization keeps this unregistered
        // test root effect-free while the whole namespace still seals.
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&records[1]),
                &[],
            ))
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .set_subtree_excluded(fixture.connection, records[1].item_id, true)
                .await
                .unwrap()
        );
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        // First attach: the unchanged head seals as the common base and the
        // verified complete remote becomes the cached sealed base.
        let first = run_round(&context, true).await.unwrap();
        assert!(first.committed.is_empty());
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(head)
        );
        let version = records[1].content_version_id.unwrap();
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(version)),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );

        // The next unchanged round is quiet and reuses that sealed base.
        let second = run_round(&context, true).await.unwrap();
        assert!(second.committed.is_empty());
        assert_eq!(
            remote.head_reads.load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(version)),
            1,
            "the sealed base is reused, never rebuilt from rows or version records"
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );
        fixture.state.close().await.unwrap();
    }

    /// The quiet-round path seals too: an unchanged round whose durable seal
    /// already exists installs the verified complete remote as the cached
    /// base, so [`PlanCache::load`] reuses exactly that namespace next round
    /// instead of a rebuilt equivalent.
    #[tokio::test]
    async fn a_quiet_round_seals_the_verified_remote_as_the_cached_base() {
        let fixture = connection_fixture().await;
        let head = CommitId::new();
        let revision = OperationId::new();
        let records = [
            item_record(
                fixture.root_item,
                None,
                "",
                ItemKind::Directory,
                None,
                revision,
            ),
            item_record(
                ItemId::new(),
                Some(fixture.root_item),
                "file.bin",
                ItemKind::File,
                Some(VersionId::new()),
                revision,
            ),
        ];
        record_common_bases(&fixture.account, fixture.connection, head, &records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(head))
            .await
            .unwrap();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, head, &records).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        for _ in 0..2 {
            let outcome = run_round(&context, true).await.unwrap();
            assert!(outcome.committed.is_empty());
        }
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(head)
        );
        let version = records[1].content_version_id.unwrap();
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(version)),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );

        // The cached base is the verified complete remote itself, not a
        // rebuilt equivalent of it.
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit: head,
            catalog_root,
        };
        let (base, verified) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(head), &cancel)
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&base, &verified),
            "the quiet round sealed the verified remote as the cached base"
        );
        fixture.state.close().await.unwrap();
    }

    /// Publication moves `HEAD`: the pre-commit verified namespace is never
    /// installed as the cached base. The new applied commit's base is rebuilt
    /// from its own sealed rows instead.
    #[tokio::test]
    async fn a_publishing_round_never_seals_the_pre_commit_namespace() {
        let fixture = connection_fixture().await;
        let previous = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            previous,
            std::slice::from_ref(&root),
        )
        .await
        .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(previous))
            .await
            .unwrap();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, previous, std::slice::from_ref(&root)).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit: previous,
            catalog_root,
        };
        let (_, verified) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(previous), &cancel)
            .await
            .unwrap();

        // One committed batch that moves HEAD past the verified namespace.
        let created = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "published-dir",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let planned = planned_round(fixture.workspace, vec![create_op(created)]);
        let batch = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap()
            .remove(0);
        let committed = CommitId::new();
        let head = RemoteHead {
            head: head_record(fixture.workspace, fixture.root_item, previous),
            etag: None,
        };
        let mut outcome = RoundOutcome::default();
        finish_commit(
            &context,
            &[],
            &planned,
            &verified,
            &head,
            &batch,
            committed,
            &mut outcome,
        )
        .await
        .unwrap();
        assert_eq!(outcome.committed, vec![committed]);
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(committed)
        );

        let (base, _) = fixture
            .plan_cache
            .load(&fixture.account, &remote, key, Some(previous), &cancel)
            .await
            .unwrap();
        assert!(
            !Arc::ptr_eq(&base, &verified),
            "publication moved HEAD; its base is never the sealed pre-commit namespace"
        );
        fixture.state.close().await.unwrap();
    }

    /// A refused base seal is no cache acceleration, never a round failure:
    /// the round continues on the durable sealed rows.
    #[tokio::test]
    async fn a_refused_base_seal_is_not_a_round_failure() {
        use hfdrive_core::storage::Sha256Digest;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let verified = Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap());
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let key = RemoteViewKey {
            connection: fixture.connection,
            workspace: fixture.workspace,
            commit: CommitId::new(),
            catalog_root: CatalogRoot::from_digest(Sha256Digest::of(b"verified")),
        };
        // A seal naming a commit other than the verified unchanged head is
        // refused; the refusal must not fail the round.
        seal_unchanged_base(&context, key, CommitId::new(), &verified)
            .await
            .unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn quiet_head_poll_records_observation_without_advancing_publication() {
        let fixture = connection_fixture().await;
        let directory = &fixture.directory;
        let root = &fixture.root;
        let account = &fixture.account;
        let workspace = fixture.workspace;
        let root_item = fixture.root_item;
        let connection = fixture.connection;
        let applied = CommitId::new();
        let prior_publication = CommitId::new();
        account
            .set_baseline(connection, BaselineKind::Applied, Some(applied))
            .await
            .unwrap();
        account
            .set_baseline(connection, BaselineKind::Published, Some(prior_publication))
            .await
            .unwrap();
        let revision = OperationId::new();
        let records = [
            item_record(root_item, None, "", ItemKind::Directory, None, revision),
            item_record(
                ItemId::new(),
                Some(root_item),
                "file.bin",
                ItemKind::File,
                Some(VersionId::new()),
                revision,
            ),
        ];
        record_common_bases(account, connection, applied, &records)
            .await
            .unwrap();
        let (remote, catalog_root) = HeadOnlyRemote::catalog(workspace, applied, &records).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        for (mode, writable) in [
            (ReconcileMode::ReadOnly, false),
            (ReconcileMode::Writable, true),
        ] {
            account
                .set_baseline(connection, BaselineKind::Observed, None)
                .await
                .unwrap();
            let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
            let context = RoundContext {
                state: &account,
                remote: &remote,
                connection,
                workspace,
                root_item_id: root_item,
                device_id: DeviceId::new(),
                mode,
                root: &root,
                staging_dir: directory.path(),
                recovery_dir: directory.path(),
                scheduler: &scheduler,
                echo: &echo,
                plan_cache: &fixture.plan_cache,
                cancel: &cancel,
            };
            run_round(&context, writable).await.unwrap();
            let baseline = account.baseline(connection).await.unwrap();
            assert_eq!(baseline.observed_commit, Some(applied));
            assert_eq!(baseline.applied_commit, Some(applied));
            assert_eq!(baseline.published_commit, Some(prior_publication));
        }
        use hfdrive_publication::MetadataRecord;
        assert_eq!(
            remote.head_reads.load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(applied)),
            2,
            "each round verifies the current commit binding"
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(
                records[1].content_version_id.unwrap()
            )),
            1
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn local_edit_replans_with_cached_views_and_fresh_head() {
        use hfdrive_publication::MetadataRecord;
        let fixture = connection_fixture().await;
        let applied = CommitId::new();
        let revision = OperationId::new();
        let records = [
            item_record(
                fixture.root_item,
                None,
                "",
                ItemKind::Directory,
                None,
                revision,
            ),
            item_record(
                ItemId::new(),
                Some(fixture.root_item),
                "file.bin",
                ItemKind::File,
                Some(VersionId::new()),
                revision,
            ),
        ];
        record_common_bases(&fixture.account, fixture.connection, applied, &records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(applied))
            .await
            .unwrap();
        let (remote, catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, applied, &records).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = read_only_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let first = run_round(&context, false).await.unwrap();
        assert!(first.deferred_operations.is_empty());

        let created = ItemId::new();
        let operation = OperationId::new();
        std::fs::create_dir(fixture.root.join("local-folder")).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(created),
            Some(applied),
            None,
            1,
            &SyncIntent::Create {
                item_id: *created.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "local-folder".to_owned(),
                kind: crate::sync::outbox::IntentKind::Directory,
                content: None,
            },
        )
        .unwrap();
        fixture.account.record_outbox(entry).await.unwrap();
        let second = run_round(&context, false).await.unwrap();
        assert_eq!(
            second.deferred_operations,
            vec![operation],
            "fresh outbox inputs must reach a fresh plan"
        );
        assert!(fixture.root.join("local-folder").is_dir());
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Observed
        );
        assert_eq!(
            remote.head_reads.load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(applied)),
            2
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Catalog(catalog_root.digest())),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Version(
                records[1].content_version_id.unwrap()
            )),
            1
        );
        fixture.state.close().await.unwrap();
    }

    fn read_only_context<'a>(
        fixture: &'a crate::sync::test_support::TestConnection,
        remote: &'a HeadOnlyRemote,
        scheduler: &'a crate::scheduler::Scheduler,
        cancel: &'a CancellationToken,
        echo: &'a tokio::sync::Mutex<crate::sync::observe::EchoTable>,
    ) -> RoundContext<'a, HeadOnlyRemote> {
        RoundContext {
            state: &fixture.account,
            remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: DeviceId::new(),
            mode: ReconcileMode::ReadOnly,
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            recovery_dir: fixture.directory.path(),
            scheduler,
            cancel,
            echo,
            plan_cache: &fixture.plan_cache,
        }
    }

    /// One new local file driven through capture and payload binding.
    async fn stage_new_file<R: RemoteOps>(
        fixture: &crate::sync::test_support::TestConnection,
        ctx: &RoundContext<'_, R>,
        base_commit: CommitId,
        name: &str,
        bytes: &[u8],
    ) -> (ItemId, OperationId, VersionId) {
        let item = ItemId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let upload = UploadId::new();
        std::fs::write(fixture.root.join(name), bytes).unwrap();
        let modified_at = "2026-12-04T00:00:00Z";
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            Some(base_commit),
            None,
            1,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: name.to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: modified_at.to_owned(),
                }),
            },
        )
        .unwrap();
        // The observed create records its durable item row together with the
        // intent, exactly as the production create observation does:
        // `upload_entry` resolves the capture source from this registry
        // ancestry.
        let source_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: item,
            parent_id: Some(fixture.root_item),
            name: name.to_owned(),
            name_key: String::from_utf8(hfdrive_core::names::collision_key(name))
                .expect("collision keys are UTF-8"),
            kind: hfdrive_state::ItemKind::File,
            revision: operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": bytes.len(), "modified_at": modified_at }),
        };
        fixture
            .account
            .record_observed_work(Some(source_row), entry, None)
            .await
            .unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(ctx, &entry).await.unwrap();
        let ready = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.state, OutboxState::PayloadReady);
        (item, operation, version)
    }

    /// Captures a newer edit of an already observed item through the same
    /// durable generation, intent and payload-binding path as the controller.
    async fn stage_content_edit<R: RemoteOps>(
        fixture: &crate::sync::test_support::TestConnection,
        ctx: &RoundContext<'_, R>,
        item: ItemId,
        base_commit: CommitId,
        name: &str,
        bytes: &[u8],
    ) -> (OperationId, VersionId) {
        std::fs::write(fixture.root.join(name), bytes).unwrap();
        let live = hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(name))
            .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                item,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let operation = OperationId::new();
        let version = VersionId::new();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, item, base_commit)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            Some(base_commit),
            base_json,
            observation.generation,
            &SyncIntent::Content {
                item_id: *item.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-04T00:00:01Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(ctx, &entry).await.unwrap();
        (operation, version)
    }

    /// One retained payload and its flushed stable capture: the write source
    /// of one ordinary key publication.
    fn staged_object(
        fixture: &crate::sync::test_support::TestConnection,
        bytes: &[u8],
    ) -> (ObjectRef, StableSnapshot) {
        use hfdrive_core::storage::{PayloadKey, Sha256Digest, XetFileId};
        let sha256 = Sha256Digest::of(bytes);
        let upload_id = UploadId::new();
        let snapshot_id = SnapshotId::new();
        let path = fixture.directory.path().join(format!("{snapshot_id}.snap"));
        std::fs::write(&path, bytes).unwrap();
        (
            ObjectRef {
                key: PayloadKey::new(upload_id),
                sha256,
                size: bytes.len() as u64,
                xet_file_id: XetFileId::new(sha256.to_string()).unwrap(),
            },
            StableSnapshot {
                snapshot_id,
                upload_id,
                path,
                size: bytes.len() as u64,
                sha256,
            },
        )
    }

    /// The ordinary outcome contract that keeps drift and exact-path issues
    /// out of `UpToDate` and schedules the follow-up retry: a round whose
    /// ordinary surface is unavailable leaves its drift pending and its
    /// inventory walk marked for retry, and never claims the connection
    /// current.
    #[tokio::test]
    async fn ordinary_drift_surfaces_in_the_round_outcome_and_schedules_retry() {
        let fixture = connection_fixture().await;
        let applied = CommitId::new();
        let revision = OperationId::new();
        let records = [
            item_record(
                fixture.root_item,
                None,
                "",
                ItemKind::Directory,
                None,
                revision,
            ),
            item_record(
                ItemId::new(),
                Some(fixture.root_item),
                "file.bin",
                ItemKind::File,
                Some(VersionId::new()),
                revision,
            ),
        ];
        record_common_bases(&fixture.account, fixture.connection, applied, &records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(applied))
            .await
            .unwrap();
        let (remote, _catalog_root) =
            HeadOnlyRemote::catalog(fixture.workspace, applied, &records).await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = read_only_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let outcome = run_round(&context, false).await.unwrap();
        // Ordinary work is unavailable on this connection: the drift stays
        // pending (never up to date), the walk is retried, and the round's
        // health carries the issue instead of clearing it.
        assert!(outcome.ordinary_drift >= 1);
        assert!(outcome.ordinary_incomplete);
        fixture.state.close().await.unwrap();
    }

    /// One Hub-only addition with an empty outbox: the round's only work is
    /// the ordinary adoption, so no outbox entry can name the commit. The
    /// recorded commit is exactly the publication evidence's committed
    /// candidate — a real child of the old head, never a self-parented
    /// duplicate of it — and its sealed base is exactly that batch's actual
    /// catalog.
    #[tokio::test]
    async fn hub_only_addition_with_an_empty_outbox_commits_the_published_candidate() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let head_commit = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, head_commit, std::slice::from_ref(&root)).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);

        // The Hub-only addition already sits in the bucket; the outbox is
        // empty, so the whole batch is ordinary work. Local materialization
        // of the adopted file is excluded here: this regression is about the
        // commit identity of an ordinary-only batch.
        remote.seed("hub.txt", b"hub bytes", Some("2026-12-03T08:00:00Z"));
        let hub_item = crate::sync::ordinary::ordinary_item_id(
            fixture.workspace,
            &hfdrive_core::storage::OrdinaryPath::new("hub.txt".to_owned()).unwrap(),
        );
        let hub_record = item_record(
            hub_item,
            Some(fixture.root_item),
            "hub.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&hub_record),
                &[],
            ))
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .set_subtree_excluded(fixture.connection, hub_item, true)
                .await
                .unwrap()
        );
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = RoundContext {
            state: &fixture.account,
            remote: &remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: DeviceId::new(),
            mode: ReconcileMode::Writable,
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            recovery_dir: fixture.directory.path(),
            scheduler: &scheduler,
            echo: &echo,
            plan_cache: &fixture.plan_cache,
            cancel: &cancel,
        };

        let outcome = run_round(&context, true).await.unwrap();

        assert_eq!(
            outcome.committed.len(),
            1,
            "exactly one committed publication"
        );
        let published = outcome.committed[0];
        assert_ne!(
            published, head_commit,
            "the committed candidate is never the old head"
        );
        let evidence = remote.published_evidence();
        assert_eq!(evidence.len(), 1);
        assert_eq!(
            evidence[0].candidate_commit, published,
            "the commit is exactly the publication evidence's committed candidate"
        );
        // The commit row is the real HEAD transition: one fresh child of the
        // old head, never a self-parented duplicate of it.
        let row = fixture
            .account
            .commit(fixture.connection, published)
            .await
            .unwrap()
            .expect("the committed candidate is recorded");
        assert_eq!(row.parent_id, Some(head_commit));
        assert!(
            fixture
                .account
                .commit(fixture.connection, head_commit)
                .await
                .unwrap()
                .is_none(),
            "the old head is never re-recorded as its own child"
        );
        // Published and applied baselines follow the same real transition.
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        assert_eq!(baseline.published_commit, Some(published));
        assert_eq!(baseline.applied_commit, Some(published));
        assert_eq!(baseline.observed_commit, Some(published));
        // The sealed base is exactly this batch's actual catalog: the root
        // and the adopted Hub-only file.
        let mut names: Vec<String> = fixture
            .account
            .list_common_bases(fixture.connection, published)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                format::from_item_record_bytes(row.item_json.as_bytes())
                    .unwrap()
                    .name
            })
            .collect();
        names.sort();
        assert_eq!(names, vec!["".to_owned(), "hub.txt".to_owned()]);
        assert!(
            fixture
                .account
                .list_common_bases(fixture.connection, head_commit)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    /// A landed ordinary-only HEAD whose response was lost has no outbox row
    /// to resume. Its independent Candidate record is settled from committed
    /// ancestry even after another writer advances HEAD, and only then does
    /// the round seal the descendant's actual namespace.
    #[tokio::test]
    async fn empty_outbox_lost_head_response_resolves_candidate_from_ancestry() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let old_head = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, old_head, std::slice::from_ref(&root)).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        remote.seed("hub.txt", b"hub bytes", Some("2026-12-03T08:00:00Z"));
        let hub_item = crate::sync::ordinary::ordinary_item_id(
            fixture.workspace,
            &hfdrive_core::storage::OrdinaryPath::new("hub.txt".to_owned()).unwrap(),
        );
        let hub_record = item_record(
            hub_item,
            Some(fixture.root_item),
            "hub.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&hub_record),
                &[],
            ))
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .set_subtree_excluded(fixture.connection, hub_item, true)
                .await
                .unwrap()
        );

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_landed_ambiguous_publication();
        let ambiguous = run_round(&context, true).await.unwrap();
        assert!(
            ambiguous.committed.is_empty(),
            "a lost response is not fabricated as success"
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );

        let candidate = remote.published_candidates().remove(0);
        let candidate_id = candidate.commit.commit_id;
        let pending = fixture
            .account
            .commit(fixture.connection, candidate_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.status, CommitStatus::Candidate);
        assert_eq!(pending.parent_id, Some(old_head));
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        assert_eq!(baseline.published_commit, Some(candidate_id));
        assert_eq!(baseline.applied_commit, None);

        // Advance HEAD with another writer before restart. Resolution must
        // walk through this descendant to the exact dispatched candidate.
        let parent = remote.read_head(&cancel).await.unwrap().unwrap();
        assert_eq!(parent.head.commit_id, candidate_id);
        let descendant_id = CommitId::new();
        let descendant = PublicationCandidate {
            head: head_record(fixture.workspace, fixture.root_item, descendant_id),
            commit: CommitV1 {
                format: format::FORMAT_NAME.to_owned(),
                schema_version: format::SCHEMA_VERSION,
                workspace_id: fixture.workspace,
                commit_id: descendant_id,
                parent_commit_id: Some(candidate_id),
                catalog_root: candidate.commit.catalog_root,
                operation_ids: Vec::new(),
                changes: Vec::new(),
                device_id: DeviceId::new(),
                created_at: "2026-12-04T00:00:00Z".to_owned(),
            },
            versions: Vec::new(),
            catalog: candidate.catalog.clone(),
            payloads: Vec::new(),
        };
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        assert!(matches!(
            remote.publish(&parent, descendant, &cancel).await.unwrap(),
            PublishResult::Committed(_)
        ));

        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.committed, vec![candidate_id]);
        let settled = fixture
            .account
            .commit(fixture.connection, candidate_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.status, CommitStatus::Committed);
        assert_eq!(settled.parent_id, Some(old_head));
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        assert_eq!(baseline.published_commit, Some(candidate_id));
        assert_eq!(baseline.applied_commit, Some(descendant_id));
        assert_eq!(baseline.observed_commit, Some(descendant_id));
        let mut names: Vec<String> = fixture
            .account
            .list_common_bases(fixture.connection, descendant_id)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                format::from_item_record_bytes(row.item_json.as_bytes())
                    .unwrap()
                    .name
            })
            .collect();
        names.sort();
        assert_eq!(names, vec!["".to_owned(), "hub.txt".to_owned()]);
        assert_eq!(
            remote.published_candidates().len(),
            2,
            "restart performs no third HEAD write"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn an_established_missing_head_preserves_baselines_and_local_bytes() {
        let fixture = connection_fixture().await;
        let path = fixture.root.join("keep.bin");
        std::fs::write(&path, b"unsynchronized local bytes").unwrap();
        let committed = CommitId::new();
        for kind in [
            BaselineKind::Applied,
            BaselineKind::Observed,
            BaselineKind::Published,
        ] {
            fixture
                .account
                .set_baseline(fixture.connection, kind, Some(committed))
                .await
                .unwrap();
        }
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let mut context = read_only_context(&fixture, &remote, &scheduler, &cancel, &echo);
        for (mode, writable) in [
            (ReconcileMode::ReadOnly, false),
            (ReconcileMode::Writable, true),
        ] {
            context.mode = mode;
            assert!(matches!(
                run_round(&context, writable).await,
                Err(PublishError::Remote(RemoteError::RemoteContentUnavailable))
            ));
            let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
            assert_eq!(baseline.observed_commit, Some(committed));
            assert_eq!(baseline.applied_commit, Some(committed));
            assert_eq!(baseline.published_commit, Some(committed));
            assert_eq!(std::fs::read(&path).unwrap(), b"unsynchronized local bytes");
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn requeued_actions_rebuild_missing_replacements_before_any_round_replay() {
        let mut fixture = connection_fixture().await;
        let previous = CommitId::new();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(previous))
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let mut actions = Vec::new();
        let mut records = Vec::new();
        for (name, kind) in [
            ("already-queued.txt", StateActionKind::DeletePlaceholder),
            ("missing-delete.txt", StateActionKind::DeletePlaceholder),
            ("missing-rename.txt", StateActionKind::Rename),
        ] {
            std::fs::write(fixture.root.join(name), b"uncaptured local bytes").unwrap();
            let file = item_record(
                ItemId::new(),
                Some(fixture.root_item),
                name,
                ItemKind::File,
                Some(VersionId::new()),
                OperationId::new(),
            );
            record_common_bases(
                &fixture.account,
                fixture.connection,
                previous,
                std::slice::from_ref(&file),
            )
            .await
            .unwrap();
            fixture
                .account
                .upsert_item(registry_item(fixture.connection, &file, None, None, None))
                .await
                .unwrap();
            // Crash boundary: the action was retired, but its replacement
            // has not yet been persisted. No fresh planner may rebind it.
            let action = fixture
                .account
                .record_local_action(LocalAction {
                    connection_id: fixture.connection,
                    action_id: ActionId::new(),
                    item_id: Some(file.item_id),
                    kind,
                    expected_file_id: None,
                    expected_generation: Some(0),
                    expected_usn: None,
                    old_version: file.content_version_id,
                    new_version: file.content_version_id,
                    source_path: Some(name.into()),
                    target_path: (kind == StateActionKind::Rename)
                        .then(|| "remote-target.txt".into()),
                    recovery_path: None,
                    state: LocalActionState::Requeued,
                })
                .await
                .unwrap();
            actions.push(action);
            records.push(file);
        }
        record_requeued_intent(
            &round_context(&fixture, &remote, &scheduler, &cancel, &echo),
            &actions[0],
        )
        .await
        .unwrap();
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let mut context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let before_actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        for (mode, writable) in [
            (ReconcileMode::ReadOnly, false),
            (ReconcileMode::Writable, true),
        ] {
            context.mode = mode;
            let result = run_round(&context, writable).await;
            if writable {
                let outcome = result.unwrap();
                assert_eq!(outcome.applied_local_actions, 0);
                assert!(outcome.committed.is_empty());
            } else {
                // Read-only recovery does not park the whole round: it reaches
                // HEAD, whose established absence is the real round error.
                assert!(matches!(
                    result,
                    Err(PublishError::Remote(RemoteError::RemoteContentUnavailable))
                ));
            }
            assert_eq!(
                remote.head_reads.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "the read-only round observes HEAD; the writable blocker adds no read"
            );
            assert_eq!(
                fixture
                    .account
                    .list_local_actions(fixture.connection, None)
                    .await
                    .unwrap(),
                before_actions
            );
            let entries = fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap();
            assert_eq!(
                entries.len(),
                actions.len(),
                "every missing row must be reconstructed before returning"
            );
            for (action, file) in actions.iter().zip(&records) {
                let operation = OperationId::from_uuid(*action.action_id.as_uuid()).unwrap();
                let entry = entries
                    .iter()
                    .find(|entry| entry.operation_id == operation)
                    .unwrap();
                assert_eq!(entry.state, OutboxState::Observed);
                assert_eq!(entry.base_commit, Some(previous));
                assert!(entry.object_ref.is_none());
                assert!(
                    matches!(parse_intent(entry).unwrap(), SyncIntent::Content { item_id, .. }
                    if item_id == *file.item_id.as_uuid())
                );
                assert_eq!(
                    fixture
                        .account
                        .observation(fixture.connection, file.item_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .generation,
                    entry.observed_generation
                );
                assert_eq!(
                    std::fs::read(fixture.root.join(&file.name)).unwrap(),
                    b"uncaptured local bytes"
                );
                let registry = fixture
                    .account
                    .item(fixture.connection, file.item_id)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(registry.name, file.name);
                assert!(!registry.deleted);
            }
            assert_eq!(
                fixture
                    .account
                    .baseline(fixture.connection)
                    .await
                    .unwrap()
                    .applied_commit,
                Some(previous)
            );
            assert!(!fixture.root.join("remote-target.txt").exists());
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_refused_delete_blocks_only_replacement_across_two_rounds() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let target = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "edited.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let peer = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "peer.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let peer_revision = OperationId::new();
        let deleted = ItemRecord {
            deleted: true,
            deletion_operation: Some(peer_revision),
            item_revision: peer_revision,
            ..file.clone()
        };
        let (mut metadata, catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            target,
            &[root.clone(), file.clone(), peer.clone()],
        )
        .await;
        remote.serve_catalog(head.clone(), metadata.clone());
        let catalog_cancel = CancellationToken::new();
        let mut pages = plan::RemotePages::new(&remote, &catalog_cancel);
        let mut writer = CatalogWriter::new(&mut pages, catalog_root);
        writer.tombstone_item(&deleted).await.unwrap();
        let catalog = writer.commit().unwrap();
        let tombstoned_root = catalog.root.digest();
        for (hash, page) in catalog.pages {
            let record = MetadataRecord::Catalog(hash);
            let body = format::to_page_bytes(&page).unwrap().into();
            if let Some((_, existing)) = metadata
                .iter_mut()
                .find(|(candidate, _)| *candidate == record)
            {
                *existing = body;
            } else {
                metadata.push((record, body));
            }
        }
        let (_, commit_body) = metadata
            .iter_mut()
            .find(|(record, _)| *record == MetadataRecord::Commit(target))
            .unwrap();
        let mut commit = format::from_commit_bytes(commit_body.as_ref()).unwrap();
        commit.catalog_root = tombstoned_root;
        *commit_body = format::to_commit_bytes(&commit).unwrap().into();
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&file),
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();

        let edited = b"edited bytes survive every read-only round";
        std::fs::write(fixture.root.join("edited.txt"), edited).unwrap();
        let action_id = ActionId::new();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(file.item_id),
                kind: StateActionKind::DeletePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: file.content_version_id,
                new_version: None,
                source_path: Some("edited.txt".into()),
                target_path: None,
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        let replacement = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let mut context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        context.mode = ReconcileMode::ReadOnly;
        CREATE_TARGET.with(|expectation| {
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: 4,
                directory: false,
                identity: Some(apply::file_identity(
                    fixture.workspace,
                    peer.item_id,
                    peer.content_version_id.unwrap(),
                )),
            });
        });

        for round in 0..2 {
            let outcome = run_round(&context, false).await.unwrap();
            assert_eq!(
                outcome.applied_local_actions,
                if round == 0 { 1 } else { 0 }
            );
            assert_eq!(
                std::fs::read(fixture.root.join("edited.txt")).unwrap(),
                edited
            );
            assert!(fixture.root.join("peer.txt").exists());
            let entries = fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap();
            assert_eq!(entries.len(), 1, "the refused delete has one replacement");
            assert_eq!(entries[0].operation_id, replacement);
            assert!(entries[0].object_ref.is_none());
            assert!(matches!(
                parse_intent(&entries[0]).unwrap(),
                SyncIntent::Content { item_id, .. } if item_id == *file.item_id.as_uuid()
            ));
            let registry = fixture
                .account
                .item(fixture.connection, file.item_id)
                .await
                .unwrap()
                .unwrap();
            assert!(!registry.deleted);
            let sealed = fixture
                .account
                .list_common_bases(fixture.connection, target)
                .await
                .unwrap();
            let sealed_file = format::from_item_record_bytes(
                sealed
                    .iter()
                    .find(|row| row.item_id == file.item_id)
                    .expect("the unresolved item retains its old base")
                    .item_json
                    .as_bytes(),
            )
            .unwrap();
            assert!(!sealed_file.deleted);
            assert!(sealed.iter().any(|row| row.item_id == peer.item_id));
        }
        assert!(CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn writable_refused_capture_peer_delete_preserves_dirty_until_local_delete() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let target = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let old_version = VersionId::new();
        let old_bytes = b"old!";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "edited.txt",
            ItemKind::File,
            Some(old_version),
            base_revision,
        );
        let deleted = ItemRecord {
            deleted: true,
            deletion_operation: Some(peer_revision),
            item_revision: peer_revision,
            ..file.clone()
        };
        let (mut metadata, catalog_root, mut head) =
            committed_catalog(fixture.workspace, target, &[root.clone(), file.clone()]).await;
        let old_version_body = version_content_metadata(fixture.workspace, old_version, old_bytes);
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(old_version) {
                *body = old_version_body.clone();
            }
        }
        remote.serve_catalog(head.clone(), metadata.clone());
        let catalog_cancel = CancellationToken::new();
        let mut pages = plan::RemotePages::new(&remote, &catalog_cancel);
        let mut writer = CatalogWriter::new(&mut pages, catalog_root);
        writer.tombstone_item(&deleted).await.unwrap();
        let catalog = writer.commit().unwrap();
        let tombstoned_root = catalog.root.digest();
        for (hash, page) in catalog.pages {
            let record = MetadataRecord::Catalog(hash);
            let body = format::to_page_bytes(&page).unwrap().into();
            if let Some((_, existing)) = metadata
                .iter_mut()
                .find(|(candidate, _)| *candidate == record)
            {
                *existing = body;
            } else {
                metadata.push((record, body));
            }
        }
        let (_, commit_body) = metadata
            .iter_mut()
            .find(|(record, _)| *record == MetadataRecord::Commit(target))
            .unwrap();
        let mut commit = format::from_commit_bytes(commit_body.as_ref()).unwrap();
        commit.catalog_root = tombstoned_root;
        *commit_body = format::to_commit_bytes(&commit).unwrap().into();
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(old_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &old_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();

        let edited_bytes = b"uncaptured edited bytes survive";
        std::fs::write(fixture.root.join("edited.txt"), edited_bytes).unwrap();
        let live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("edited.txt"))
                .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let edit_operation = OperationId::new();
        let edit_base = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let edit = intent_entry(
            fixture.connection,
            edit_operation,
            Some(file.item_id),
            Some(initial),
            edit_base,
            observation.generation,
            &SyncIntent::Content {
                item_id: *file.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, edit, None)
            .await
            .unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, edit_operation)
            .await
            .unwrap()
            .unwrap();
        let blocked_scheduler =
            crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: 1,
                minimum_free_bytes: 0,
                ..Default::default()
            });
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let blocked_context = round_context(&fixture, &remote, &blocked_scheduler, &cancel, &echo);
        assert!(matches!(
            upload_entry(&blocked_context, &entry).await,
            Err(PublishError::Capture {
                code: "reservation_too_large",
                ..
            })
        ));

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.committed.len(), 0);
        assert_eq!(
            std::fs::read(fixture.root.join("edited.txt")).unwrap(),
            edited_bytes
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert!(actions.iter().any(|action| {
            action.item_id == Some(file.item_id)
                && action.kind == StateActionKind::Other
                && action.state == LocalActionState::Applied
        }));
        assert!(!actions.iter().any(|action| {
            action.item_id == Some(file.item_id)
                && action.kind == StateActionKind::DeletePlaceholder
        }));
        let recovered: Vec<Vec<u8>> = std::fs::read_dir(fixture.directory.path())
            .unwrap()
            .filter_map(|entry| {
                let path = entry.unwrap().path();
                (path.extension().and_then(|extension| extension.to_str()) == Some("recovered"))
                    .then(|| std::fs::read(path).unwrap())
            })
            .collect();
        assert!(
            recovered
                .iter()
                .any(|bytes| bytes.as_slice() == edited_bytes)
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, edit_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Observed
        );

        // Only a later verified local deletion retires the uncaptured edit.
        std::fs::remove_file(fixture.root.join("edited.txt")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(file.item_id),
            Some(initial),
            None,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *file.item_id.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();
        run_round(&context, true).await.unwrap();
        for operation in [edit_operation, delete_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete
            );
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn refused_remote_rename_captures_original_path_and_finishes_next_writable_round() {
        refused_namespace_keeps_base_until_replacement(false).await;
    }

    #[tokio::test]
    async fn refused_remote_delete_reconciles_content_against_live_base_next_writable_round() {
        refused_namespace_keeps_base_until_replacement(true).await;
    }

    async fn refused_namespace_keeps_base_until_replacement(remote_deleted: bool) {
        use hfdrive_core::reconcile::CatalogView;
        use hfdrive_core::storage::{PayloadKey, Sha256Digest, XetFileId};

        let fixture = connection_fixture().await;
        let path = std::path::PathBuf::from("a");
        let bytes = b"local bytes must survive";
        std::fs::write(fixture.root.join(&path), bytes).unwrap();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "a",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let remote_operation = OperationId::new();
        let changed = if remote_deleted {
            ItemRecord {
                deleted: true,
                deletion_operation: Some(remote_operation),
                item_revision: remote_operation,
                ..file.clone()
            }
        } else {
            ItemRecord {
                name: "b".to_owned(),
                location_operation: remote_operation,
                item_revision: remote_operation,
                ..file.clone()
            }
        };
        let base = CatalogView::new(vec![item_state(&root), item_state(&file)]).unwrap();
        let remote_view = CatalogView::new(vec![item_state(&root), item_state(&changed)]).unwrap();
        let sources = PlanSources {
            base: Arc::new(base),
            remote: Arc::new(remote_view),
            intents: Vec::new(),
        };
        let previous = CommitId::new();
        let target = CommitId::new();
        record_common_bases(
            &fixture.account,
            fixture.connection,
            previous,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let base_file = item_state(&file);
        fixture
            .account
            .upsert_item(registry_item(
                fixture.connection,
                &file,
                base_file.content_sha256,
                base_file.content_size,
                None,
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(previous))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Observed, Some(target))
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let head = RemoteHead {
            head: head_record(fixture.workspace, fixture.root_item, target),
            etag: None,
        };

        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert!(planned.plan.remote_ops.is_empty());
        let mut facts = bind_action_facts(&context, &planned.plan, &sources)
            .await
            .unwrap();
        for fact in facts.values_mut() {
            fact.expected_file_id = None; // The journal cannot prove the current occupant.
        }
        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        let original = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(
            original[0].kind,
            if remote_deleted {
                StateActionKind::DeletePlaceholder
            } else {
                StateActionKind::Rename
            }
        );
        assert_eq!(original[0].source_path.as_ref(), Some(&path));

        // Replanning must retain the original refused guard, not bless drift.
        let retry = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        let retry_facts = bind_action_facts(&context, &retry.plan, &sources)
            .await
            .unwrap();
        plan::persist_plan_records(
            &fixture.account,
            fixture.connection,
            &retry.plan,
            &retry_facts,
        )
        .await
        .unwrap();
        let pending = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].action_id, original[0].action_id);
        assert_eq!(pending[0].expected_file_id, None);

        let mut outcome = RoundOutcome::default();
        // This refused-replacement path returns before any seal; the key only
        // names the unchanged head a seal would have to target.
        finish_remote_application(
            &context,
            &[],
            &retry,
            &sources.remote,
            RemoteViewKey {
                connection: fixture.connection,
                workspace: fixture.workspace,
                commit: head.head.commit_id,
                catalog_root: CatalogRoot::from_digest(Sha256Digest::of(b"never-sealed")),
            },
            &head,
            &mut outcome,
            &std::collections::BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(outcome.applied_local_actions, 0);
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        assert_eq!(
            baseline.applied_commit,
            Some(previous),
            "refusal must not adopt R as B"
        );
        assert_eq!(baseline.observed_commit, Some(target));
        assert!(
            fixture
                .account
                .list_common_bases(fixture.connection, target)
                .await
                .unwrap()
                .is_empty()
        );
        let registry = fixture
            .account
            .item(fixture.connection, file.item_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry.name, "a");
        assert!(
            !registry.deleted,
            "the replacement content still needs a live base"
        );
        assert_eq!(std::fs::read(fixture.root.join(&path)).unwrap(), bytes);
        assert!(!fixture.root.join("b").exists());
        let action = fixture
            .account
            .local_action(fixture.connection, original[0].action_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(action.state, LocalActionState::Requeued);
        assert_eq!(action.expected_file_id, None);
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        let error = fixture
            .account
            .work_error(
                fixture.connection,
                hfdrive_state::WorkErrorKind::Action,
                *action.action_id.as_uuid(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            error.error_code,
            crate::sync::work_errors::codes::LOCAL_APPLY_FAILED
        );
        let entries = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.state, OutboxState::Observed);
        assert_eq!(entry.base_commit, Some(previous));
        assert_eq!(
            format::from_item_record_bytes(entry.base_json.as_ref().unwrap().as_bytes()).unwrap(),
            file,
        );
        let SyncIntent::Content { item_id, content } = parse_intent(entry).unwrap() else {
            panic!("surviving bytes must queue content against the original live file");
        };
        assert_eq!(item_id, *file.item_id.as_uuid());
        let observation = fixture
            .account
            .observation(fixture.connection, file.item_id)
            .await
            .unwrap()
            .unwrap();
        assert!(observation.dirty);
        assert_eq!(entry.observed_generation, observation.generation);
        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 1
            },
        );
        assert_eq!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap(),
            entries,
            "revisiting a requeued action must not duplicate its intent",
        );

        // The controller still runs publication rounds when upload admission
        // fails. An unbound replacement must stop before any fresh action can
        // legitimize the remote delete/rename against the surviving source.
        let blocked_scheduler =
            crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: 1,
                minimum_free_bytes: 0,
                ..Default::default()
            });
        let mut blocked_context =
            round_context(&fixture, &remote, &blocked_scheduler, &cancel, &echo);
        assert!(matches!(
            upload_entry(&blocked_context, entry).await,
            Err(PublishError::Capture {
                code: "reservation_too_large",
                ..
            }),
        ));
        let before_actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        for (mode, writable) in [
            (ReconcileMode::ReadOnly, false),
            (ReconcileMode::Writable, true),
        ] {
            blocked_context.mode = mode;
            let result = run_round(&blocked_context, writable).await;
            if writable {
                let blocked = result.unwrap();
                assert_eq!(blocked.applied_local_actions, 0);
                assert!(blocked.committed.is_empty());
            } else {
                // The unbound replacement must not suppress read-only remote
                // observation. This fixture's established HEAD is absent, so
                // that observation reports its real availability error.
                assert!(matches!(
                    result,
                    Err(PublishError::Remote(RemoteError::RemoteContentUnavailable))
                ));
            }
            assert_eq!(
                fixture
                    .account
                    .list_local_actions(fixture.connection, None)
                    .await
                    .unwrap(),
                before_actions
            );
            assert_eq!(
                fixture
                    .account
                    .item(fixture.connection, file.item_id)
                    .await
                    .unwrap()
                    .unwrap(),
                registry
            );
            assert_eq!(
                fixture
                    .account
                    .baseline(fixture.connection)
                    .await
                    .unwrap()
                    .applied_commit,
                Some(previous),
            );
            assert_eq!(std::fs::read(fixture.root.join(&path)).unwrap(), bytes);
            assert!(!fixture.root.join("b").exists());
        }
        assert_eq!(
            remote.head_reads.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "only the read-only round reads the missing established HEAD"
        );
        let unbound = fixture
            .account
            .outbox_entry(fixture.connection, entry.operation_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unbound.state, OutboxState::Observed);
        assert!(unbound.object_ref.is_none());
        assert!(unbound.snapshot_id.is_none());

        // This is the same registry path lookup used by upload_entry. Capture
        // real source bytes before the second round, never the remote target b.
        let source = item_path(&context, file.item_id).await.unwrap();
        assert_eq!(source, path);
        let request = crate::sync::capture::CaptureRequest {
            connection_id: fixture.connection,
            source: fixture.root.join(source),
            staging_dir: fixture.directory.path().to_path_buf(),
            item_id: file.item_id,
            operation_id: entry.operation_id,
            snapshot_id: SnapshotId::new(),
            upload_id: UploadId::from_uuid(content.upload_id).unwrap(),
            expected: None,
            workspace: fixture.workspace,
        };
        let captured = crate::sync::capture::capture_local_change(
            &fixture.account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&captured.staged.staged_path).unwrap(), bytes);
        assert_eq!(captured.staged.sha256, Sha256Digest::of(bytes));
        save_journal(
            &fixture.account,
            fixture.connection,
            entry.operation_id,
            &PayloadCheckpoints {
                capture: Some(captured.evidence.clone()),
                ..Default::default()
            },
            TransferState::InProgress,
        )
        .await
        .unwrap();
        fixture
            .account
            .transition_outbox(
                fixture.connection,
                entry.operation_id,
                OutboxTransition::SnapshotReady {
                    snapshot_id: request.snapshot_id,
                },
            )
            .await
            .unwrap();
        let object = ObjectRef {
            key: PayloadKey::new(request.upload_id),
            sha256: captured.staged.sha256,
            size: captured.staged.size,
            xet_file_id: XetFileId::new("0123456789abcdef".repeat(4)).unwrap(),
        };
        let ready = fixture
            .account
            .transition_outbox(
                fixture.connection,
                entry.operation_id,
                OutboxTransition::PayloadReady { object_ref: object },
            )
            .await
            .unwrap();

        // Rebuild B from the persisted applied commit, not the remote view.
        // In particular a deletion's content intent must not see a tombstone.
        let base_rows = fixture
            .account
            .list_common_bases(fixture.connection, baseline.applied_commit.unwrap())
            .await
            .unwrap();
        let base = CatalogView::new(
            base_rows
                .iter()
                .map(|row| {
                    item_state(&format::from_item_record_bytes(row.item_json.as_bytes()).unwrap())
                })
                .collect(),
        )
        .unwrap();
        assert!(!base.get(file.item_id).unwrap().deleted);
        let second_sources = PlanSources {
            intents: build_local_intents(std::slice::from_ref(&ready), &base, &sources.remote),
            base: Arc::new(base),
            remote: sources.remote,
        };
        assert_eq!(second_sources.intents.len(), 1);
        let second = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &second_sources,
        )
        .await
        .unwrap();
        assert_eq!(second.plan.remote_ops.len(), 1);
        let replacement = &second.plan.remote_ops[0].record;
        assert_eq!(replacement.item_id, file.item_id);
        assert!(!replacement.deleted);
        assert_eq!(replacement.name, if remote_deleted { "a" } else { "b" });
        assert_eq!(
            replacement.content_version_id,
            Some(VersionId::from_uuid(content.version_id).unwrap())
        );
        assert_eq!(
            second.plan.local_actions.len(),
            if remote_deleted { 0 } else { 1 }
        );
        let facts = bind_action_facts(&context, &second.plan, &second_sources)
            .await
            .unwrap();
        plan::persist_plan_records(&fixture.account, fixture.connection, &second.plan, &facts)
            .await
            .unwrap();

        // Exercise the durable post-publication boundary with this real plan;
        // this regression does not perform or claim a remote service write.
        let batch = second
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap()
            .remove(0);
        let committed = CommitId::new();
        let published_entry = fixture
            .account
            .transition_outbox(
                fixture.connection,
                ready.operation_id,
                OutboxTransition::MetadataReady {
                    candidate_commit: committed,
                    candidate_head_json: to_json(&head_record(
                        fixture.workspace,
                        fixture.root_item,
                        committed,
                    ))
                    .unwrap(),
                    expected_etag: "fixture-etag".to_owned(),
                },
            )
            .await
            .unwrap();
        let mut second_outcome = RoundOutcome::default();
        let target = fixture.root.join(&replacement.name);
        let identity = hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
            fixture.workspace,
            file.item_id,
            VersionId::from_uuid(content.version_id).unwrap(),
        );
        MARK_TARGET.with(|expected| {
            assert!(expected.borrow_mut().replace((target, identity)).is_none());
        });
        finish_commit(
            &context,
            &[published_entry],
            &second,
            &second_sources.remote,
            &head,
            &batch,
            committed,
            &mut second_outcome,
        )
        .await
        .unwrap();
        assert!(
            MARK_TARGET.with(|expected| expected.borrow().is_none()),
            "a real capture journal must reach in-sync marking at the applied target"
        );
        assert_eq!(
            load_journal(&fixture.account, fixture.connection, ready.operation_id)
                .await
                .unwrap()
                .capture,
            Some(captured.evidence),
            "target USN rebinding must not rewrite the original capture journal",
        );
        assert_eq!(second_outcome.committed, vec![committed]);
        assert_eq!(
            second_outcome.published_operations,
            vec![ready.operation_id]
        );
        assert_eq!(
            second_outcome.applied_local_actions,
            if remote_deleted { 0 } else { 1 }
        );
        let baseline = fixture.account.baseline(fixture.connection).await.unwrap();
        assert_eq!(baseline.applied_commit, Some(committed));
        assert_eq!(baseline.published_commit, Some(committed));
        let registry = fixture
            .account
            .item(fixture.connection, file.item_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry.name, replacement.name);
        assert!(!registry.deleted);
        assert_eq!(
            std::fs::read(fixture.root.join(&registry.name)).unwrap(),
            bytes
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome::default(),
            "a completed replacement must not cause a permanent LocalApply loop",
        );
        fixture.state.close().await.unwrap();
    }

    /// The interval between a replacement's completion and the retirement of
    /// its obsolete journal row is user-editable time. Retirement keeps the
    /// row as inert `Requeued` history without recording materialization
    /// evidence or a provider echo, so an edit made in that interval is
    /// observed as local work instead of being sampled and discarded as the
    /// refused action's fallout.
    #[tokio::test]
    async fn a_user_edit_between_replacement_completion_and_retirement_is_local_work() {
        let fixture = connection_fixture().await;
        let item = ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: item,
                parent_id: Some(fixture.root_item),
                name: "report.txt".to_owned(),
                name_key: "report.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: OperationId::new(),
                content_version_id: Some(VersionId::new()),
                deleted: false,
                metadata_json: serde_json::json!({ "size": 16 }),
            })
            .await
            .unwrap();
        // Unmaterialized generation-zero presence: the refused create's item.
        fixture
            .account
            .set_subtree_excluded(fixture.connection, item, true)
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, item, false)
            .await
            .unwrap();
        std::fs::write(fixture.root.join("report.txt"), b"replacement bytes").unwrap();

        // The refused action, journaled Requeued, and its replacement: the
        // action UUID identifies the replacement operation.
        let action_id = ActionId::new();
        let operation = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(item),
                kind: StateActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: Some(0),
                expected_usn: None,
                old_version: None,
                new_version: Some(VersionId::new()),
                source_path: None,
                target_path: Some(std::path::PathBuf::from("report.txt")),
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        fixture
            .account
            .record_outbox(
                intent_entry(
                    fixture.connection,
                    operation,
                    Some(item),
                    None,
                    None,
                    0,
                    &SyncIntent::Content {
                        item_id: *item.as_uuid(),
                        content: PendingContent {
                            upload_id: *UploadId::new().as_uuid(),
                            version_id: *VersionId::new().as_uuid(),
                            modified_at: display_timestamp(now_100ns()),
                        },
                    },
                )
                .unwrap(),
            )
            .await
            .unwrap();
        for transition in [
            OutboxTransition::MetadataReady {
                candidate_commit: CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            OutboxTransition::Published,
            OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, operation, transition)
                .await
                .unwrap();
        }
        fixture
            .account
            .complete_outbox(fixture.connection, operation)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
        );

        // The user edits the file after the replacement settled but before
        // the obsolete journal row is retired.
        std::fs::write(fixture.root.join("report.txt"), b"user edit").unwrap();

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert_eq!(
            execute_pending_actions(&ctx).await.unwrap(),
            LocalActionOutcome::default()
        );
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Requeued,
            "retirement leaves the refused row as retained recovery history",
        );
        // Retirement records no materialization evidence ...
        let observation = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observation.generation, 0);
        assert_eq!(observation.observed_usn, None);
        // ... and no provider echo ...
        assert!(!echo.lock().await.in_window(item));
        // ... so the interval edit stays local work.
        let classification = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &*echo.lock().await,
            std::path::Path::new("report.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            now_ms(),
        )
        .await;
        assert!(
            matches!(
                classification,
                crate::sync::observe::Classification::ContentChanged { item_id: changed, .. } if changed == item,
            ),
            "the interval edit must be produced as local work, got {classification:?}",
        );
        fixture.state.close().await.unwrap();
    }

    /// A local delete and a Hub delete converge only in the second commit
    /// batch. The first batch must leave the outbox intent active: its actual
    /// selected namespace still contains the live file.
    #[tokio::test]
    async fn later_batch_deletion_stays_active_until_its_namespace_commits() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let deleted = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "zz-delete.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), deleted.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, deleted.clone()],
        )
        .await
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&deleted),
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        // The bulk directory contributes exactly 1,000 earlier operations;
        // the tombstone at zz-delete.txt is operation 1,001.
        seed_excluded_bulk(&fixture, &remote, format::MAX_COMMIT_OPERATIONS - 1).await;

        let delete_operation = OperationId::new();
        let base_json = String::from_utf8(format::to_item_record_bytes(&deleted).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            delete_operation,
            Some(deleted.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Delete {
                item_id: *deleted.item_id.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let first = run_round(&context, true).await.unwrap();
        assert_eq!(first.committed.len(), 1);
        assert!(!first.published_operations.contains(&delete_operation));
        let active = fixture
            .account
            .outbox_entry(fixture.connection, delete_operation)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(active.state, OutboxState::Complete);
        assert_eq!(
            active.state,
            OutboxState::Observed,
            "the unproven outcome was never dispatched"
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        assert!(
            !candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == deleted.item_id)
        );
        let first_namespace = sealed_matches_candidate(&context, &candidates[0]).await;
        assert!(!first_namespace.get(deleted.item_id).unwrap().deleted);

        let second = run_round(&context, true).await.unwrap();
        assert_eq!(second.committed.len(), 1);
        assert!(second.published_operations.contains(&delete_operation));
        let completed = fixture
            .account
            .outbox_entry(fixture.connection, delete_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completed.state, OutboxState::Complete);
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let second_namespace = sealed_matches_candidate(&context, &candidates[1]).await;
        assert!(second_namespace.get(deleted.item_id).unwrap().deleted);
        fixture.state.close().await.unwrap();
    }

    /// The contested path is the first operation and its preserved Hub copy
    /// lies beyond the commit bound. The first batch must pull the dependent
    /// pair together instead of rejecting a zero-length prefix or requiring
    /// every intervening bulk operation to fit. Its placeholder runs against
    /// that first committed namespace; unrelated trailing work re-plans next.
    #[tokio::test]
    async fn front_conflict_group_commits_with_copy_before_intervening_bulk() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 3);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let old_version = VersionId::new();
        let contested = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "a.txt",
            ItemKind::File,
            Some(old_version),
            revision,
        );
        let (metadata, _catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            initial,
            &[root.clone(), contested.clone()],
        )
        .await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, contested.clone()],
        )
        .await
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&contested),
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        // a.txt is first. bulk/ + 997 files then fill the operation bound;
        // zzzz-filler.txt and the generated conflict copy start the next
        // batch in the unmodified core batcher.
        seed_excluded_bulk(&fixture, &remote, format::MAX_COMMIT_OPERATIONS - 3).await;
        let trailing_path =
            hfdrive_core::storage::OrdinaryPath::new("zzzz-filler.txt".to_owned()).unwrap();
        let trailing = item_record(
            crate::sync::ordinary::ordinary_item_id(fixture.workspace, &trailing_path),
            Some(fixture.root_item),
            "zzzz-filler.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&trailing),
                &[],
            ))
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .set_subtree_excluded(fixture.connection, trailing.item_id, true)
                .await
                .unwrap()
        );
        remote.seed("zzzz-filler.txt", b"fill", Some("2026-12-03T08:00:00Z"));
        let losing = b"hub-loser";
        let winning = b"local-winner";
        remote.seed("a.txt", losing, Some("2026-12-03T08:00:00Z"));
        std::fs::write(fixture.root.join("a.txt"), winning).unwrap();

        // UUIDv4 ordinary operations always sort above this durable local
        // operation, so the local content side deterministically wins.
        let local_operation = OperationId::from_uuid(uuid::Uuid::from_u128(1)).unwrap();
        let local_version = VersionId::new();
        let upload = UploadId::new();
        let base_json =
            String::from_utf8(format::to_item_record_bytes(&contested).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            local_operation,
            Some(contested.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Content {
                item_id: *contested.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *local_version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, local_operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(&context, &entry).await.unwrap();
        let ready = fixture
            .account
            .outbox_entry(fixture.connection, local_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.state, OutboxState::PayloadReady);
        let identity = hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
            fixture.workspace,
            contested.item_id,
            local_version,
        );
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((fixture.root.join("a.txt"), identity))
                    .is_none()
            );
        });
        CREATE_TARGET.with(|expectation| {
            assert!(expectation.borrow_mut().is_empty());
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: losing.len() as u64,
                directory: false,
                identity: None,
            });
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let first = run_round(&context, true).await.unwrap();
        assert_eq!(first.committed.len(), 1);
        assert_eq!(first.published_operations, vec![local_operation]);
        assert_eq!(
            first.applied_local_actions, 1,
            "the committed conflict copy placeholder runs"
        );
        assert_eq!(remote.bytes_of("a.txt").unwrap().as_ref(), winning);
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        assert!(
            candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == contested.item_id)
        );
        let first_namespace = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            first_namespace
                .get(contested.item_id)
                .unwrap()
                .content_version_id,
            Some(local_version)
        );
        let copy = first_namespace
            .iter()
            .find(|state| state.name.contains("(conflict "))
            .expect("the first batch includes the preserved losing claim")
            .clone();
        assert!(
            candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == copy.item_id)
        );
        assert_eq!(remote.bytes_of(&copy.name).unwrap().as_ref(), losing);
        assert!(
            fixture.root.join(&copy.name).exists(),
            "its placeholder runs after its version commits"
        );
        let created = CREATED_PLACEHOLDERS.with(|created| {
            created
                .borrow_mut()
                .pop()
                .expect("the first-batch placeholder was created")
        });
        assert!(
            CREATED_PLACEHOLDERS.with(|created| created.borrow().is_empty()),
            "the checked boundary saw exactly one placeholder creation",
        );
        assert_eq!(created.0, copy.name);
        assert_eq!(
            created.1,
            hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                fixture.workspace,
                copy.item_id,
                copy.content_version_id.unwrap(),
            ),
            "the placeholder names the committed copy at its committed losing version",
        );

        let second = run_round(&context, true).await.unwrap();
        assert_eq!(second.committed.len(), 1);
        assert!(second.published_operations.is_empty());
        assert_eq!(second.applied_local_actions, 0);
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let second_namespace = sealed_matches_candidate(&context, &candidates[1]).await;
        assert_eq!(
            second_namespace
                .get(contested.item_id)
                .unwrap()
                .content_version_id,
            Some(local_version)
        );
        assert!(second_namespace.get(copy.item_id).is_some());
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn all_preserved_copies_crossing_a_batch_boundary_stay_with_the_contested_item() {
        use hfdrive_core::reconcile::{ConflictKind, ConflictOutcome, ConflictRecord};

        let workspace = WorkspaceId::new();
        let root_id = ItemId::new();
        let root = item_record(
            root_id,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let contested = item_record(
            ItemId::new(),
            Some(root_id),
            "a.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let content_copy = item_record(
            ItemId::new(),
            Some(root_id),
            "a (content conflict).txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let location_copy = item_record(
            ItemId::new(),
            Some(root_id),
            "a (location conflict).txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let mut records = vec![contested.clone()];
        for index in 0..(format::MAX_COMMIT_OPERATIONS - 2) {
            records.push(item_record(
                ItemId::new(),
                Some(root_id),
                &format!("filler-{index:04}.txt"),
                ItemKind::File,
                Some(VersionId::new()),
                OperationId::new(),
            ));
        }
        // The first core batch contains the contested item and content copy;
        // the location copy is the first operation of the second batch.
        records.push(content_copy.clone());
        records.push(location_copy.clone());
        assert_eq!(records.len(), format::MAX_COMMIT_OPERATIONS + 1);
        let mut planned =
            planned_round(workspace, records.iter().cloned().map(create_op).collect());
        planned.plan.conflicts = [
            (ConflictKind::ContentDivergence, &content_copy),
            (ConflictKind::RenameRace, &location_copy),
        ]
        .into_iter()
        .map(|(kind, copy)| ConflictRecord {
            conflict_id: hfdrive_core::ids::ConflictId::new(),
            kind,
            item_id: contested.item_id,
            competing_operations: [contested.item_revision, copy.item_revision]
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
            sides: Vec::new(),
            outcome: ConflictOutcome::KeepBoth,
            preserved_item_id: Some(copy.item_id),
            preserved_version_id: copy.content_version_id,
            preserved_name: Some(copy.name.clone()),
            preserved_parent_id: copy.parent_id,
        })
        .collect();
        let committed = CatalogView::new(vec![item_state(&root)]).unwrap();
        let mut batches = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap();
        assert_eq!(batches.len(), 2);
        let mut batch = batches.remove(0);
        assert!(
            batch
                .remote_ops
                .iter()
                .any(|op| op.record.item_id == content_copy.item_id)
        );
        assert!(
            !batch
                .remote_ops
                .iter()
                .any(|op| op.record.item_id == location_copy.item_id)
        );

        keep_conflict_operations_together(&planned.plan, &committed, &mut batch).unwrap();

        let selected: BTreeSet<ItemId> = batch
            .remote_ops
            .iter()
            .map(|op| op.record.item_id)
            .collect();
        assert!(selected.contains(&contested.item_id));
        assert!(
            selected.contains(&content_copy.item_id),
            "the in-bound copy is not displaced"
        );
        assert!(
            selected.contains(&location_copy.item_id),
            "the split copy joins the same group"
        );
        assert_eq!(batch.remote_ops.len(), format::MAX_COMMIT_OPERATIONS);
        assert_eq!(batch.operation_ids.len(), format::MAX_COMMIT_OPERATIONS);
        assert_eq!(batch.changes.len(), batch.remote_ops.len());
    }

    #[tokio::test]
    async fn ordinary_write_error_parks_prepared_entry_and_retries_to_success() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (item, operation, version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "retry.txt",
            b"retry-after-transport-error",
        )
        .await;
        remote.fail_next_ordinary_write();
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let error = run_round(&context, true).await.unwrap_err();
        assert!(matches!(
            error,
            PublishError::Ordinary(OrdinaryError::Remote(RemoteError::Transport))
        ));
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parked.state, OutboxState::PublishUnknown);
        assert!(remote.published_candidates().is_empty());
        assert!(remote.bytes_of("retry.txt").is_none());

        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("retry.txt"),
                        hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                            fixture.workspace,
                            item,
                            version,
                        ),
                    ))
                    .is_none()
            );
        });
        let retried = run_round(&context, true).await.unwrap();
        assert_eq!(retried.committed.len(), 1);
        assert_eq!(retried.published_operations, vec![operation]);
        assert_eq!(
            remote.bytes_of("retry.txt").unwrap().as_ref(),
            b"retry-after-transport-error"
        );
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert_eq!(remote.published_candidates().len(), 1);
        let complete = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(complete.state, OutboxState::Complete);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_move_only_recovery_reopens_and_applies_peer_content_before_sealing() {
        let mut fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let peer_commit = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let old_version = VersionId::new();
        let peer = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "peer.txt",
            ItemKind::File,
            Some(old_version),
            base_revision,
        );
        let peer_revision = OperationId::new();
        let peer_version = VersionId::new();
        let old_bytes = b"old!";
        let peer_bytes = b"new!";
        let peer_changed = ItemRecord {
            content_version_id: Some(peer_version),
            item_revision: peer_revision,
            content_operation: peer_revision,
            ..peer.clone()
        };
        let (mut metadata, _, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), peer_changed.clone()],
        )
        .await;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(peer_version) {
                *body = version_content_metadata(fixture.workspace, peer_version, peer_bytes);
            }
        }
        metadata.push((
            MetadataRecord::Version(old_version),
            version_content_metadata(fixture.workspace, old_version, old_bytes),
        ));
        let peer_object_key = metadata
            .iter()
            .find(|(record, _)| *record == MetadataRecord::Version(peer_version))
            .map(|(_, body)| format::from_version_bytes(body).unwrap().object_key)
            .unwrap();
        remote.seed_payload(peer_object_key, peer_bytes);
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let peer_path = hfdrive_core::storage::OrdinaryPath::new("peer.txt".to_owned()).unwrap();
        remote.seed("peer.txt", peer_bytes, Some("2026-12-04T00:00:00Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &peer_path,
            binding,
            peer.item_id,
            peer_version,
            peer_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, peer.clone()],
        )
        .await
        .unwrap();
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &peer,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(4),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &old_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("peer.txt"), old_bytes).unwrap();
        let peer_live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("peer.txt"))
                .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                peer.item_id,
                peer_live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        std::fs::rename(
            fixture.root.join("peer.txt"),
            fixture.root.join("moved.txt"),
        )
        .unwrap();
        let moved_live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("moved.txt"))
                .unwrap();
        let move_observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                peer.item_id,
                moved_live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let move_operation = OperationId::new();
        let move_base = fixture
            .account
            .get_common_base(fixture.connection, peer.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let move_entry = intent_entry(
            fixture.connection,
            move_operation,
            Some(peer.item_id),
            Some(initial),
            move_base,
            move_observation.generation,
            &SyncIntent::Move {
                item_id: *peer.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "moved.txt".to_owned(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, move_entry, None)
            .await
            .unwrap();
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(remote.published_candidates().len(), 1);

        let original_peer =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("moved.txt"))
                .unwrap();
        INTERRUPT_AFTER_RECOVERY.with(|slot| {
            assert!(slot.borrow_mut().replace(move_operation).is_none());
        });
        assert!(matches!(
            run_round(&context, true).await,
            Err(PublishError::LocalApply(
                "the candidate recovery was interrupted"
            ))
        ));
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, move_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::LocalApplyPending,
            "the interruption follows the final member's durable transition"
        );

        // Reopen with a cold plan cache. The only active row is now
        // LocalApplyPending, and it must still reconstruct the candidate's
        // peer-content action before the applied base can advance.
        drop(context);
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        fixture.plan_cache = PlanCache::default();
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("moved.txt"), original_peer))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(bytes.borrow_mut().replace(peer_bytes.to_vec()).is_none());
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![move_operation]);
        assert_eq!(
            recovered.applied_local_actions, 1,
            "the peer content edit is applied at the recovered move location before sealing"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("moved.txt")).unwrap(),
            peer_bytes
        );
        assert!(!fixture.root.join("peer.txt").exists());
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                peer.item_id,
                peer_version,
            )),
            "the actual moved placeholder receives the peer content identity"
        );
        assert!(UPDATE_CAPTURE_TARGET.with(|target| target.borrow().is_none()));
        assert!(UPDATE_CAPTURE_BYTES.with(|bytes| bytes.borrow().is_none()));
        assert_eq!(remote.published_candidates().len(), 1);
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(peer.item_id).unwrap().content_version_id,
            Some(peer_version)
        );
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_same_size_content_edit_refreshes_existing_placeholder_identity() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let old_version = VersionId::new();
        let old_bytes = b"old!";
        let new_bytes = b"new!";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "same-size.txt",
            ItemKind::File,
            Some(old_version),
            base_revision,
        );
        let (mut metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let old_body = version_content_metadata(fixture.workspace, old_version, old_bytes);
        let old_object = format::from_version_bytes(&old_body).unwrap().object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(old_version) {
                *body = old_body.clone();
            }
        }
        remote.seed_payload(old_object, old_bytes);
        remote.seed("same-size.txt", old_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("same-size.txt".to_owned()).unwrap(),
            binding,
            file.item_id,
            old_version,
            base_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(old_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &old_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("same-size.txt"), old_bytes).unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (operation, new_version) = stage_content_edit(
            &fixture,
            &context,
            file.item_id,
            initial,
            "same-size.txt",
            new_bytes,
        )
        .await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PublishUnknown
        );
        remote.seed(
            "unrelated-hub-file.txt",
            b"unrelated Hub work must wait for recovered hydration identity",
            Some("2026-12-04T00:00:01Z"),
        );

        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("same-size.txt"),
                        apply::file_identity(fixture.workspace, file.item_id, new_version),
                    ))
                    .is_none()
            );
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert!(
            MARK_TARGET.with(|expected| expected.borrow().is_none()),
            "recovery converts the existing file to the new hydration version"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("same-size.txt")).unwrap(),
            new_bytes
        );
        assert_eq!(remote.published_candidates().len(), 1);
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(file.item_id).unwrap().content_version_id,
            Some(new_version)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_content_edit_recovery_still_applies_peer_rename() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let peer_commit = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let old_version = VersionId::new();
        let old_bytes = b"old!";
        let edited_bytes = b"local edit wins content";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "before.txt",
            ItemKind::File,
            Some(old_version),
            base_revision,
        );
        let peer_renamed = ItemRecord {
            name: "peer.txt".to_owned(),
            item_revision: peer_revision,
            location_operation: peer_revision,
            ..file.clone()
        };
        let (mut metadata, _, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), peer_renamed.clone()],
        )
        .await;
        let old_version_body = version_content_metadata(fixture.workspace, old_version, old_bytes);
        let old_object = format::from_version_bytes(&old_version_body)
            .unwrap()
            .object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(old_version) {
                *body = old_version_body.clone();
            }
        }
        remote.seed_payload(old_object, old_bytes);
        remote.seed("peer.txt", old_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("peer.txt".to_owned()).unwrap(),
            binding,
            file.item_id,
            old_version,
            peer_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(old_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &old_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("before.txt"), old_bytes).unwrap();
        let original =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("before.txt"))
                .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                original.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (created, create_operation, create_version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "captured-create.txt",
            b"captured create",
        )
        .await;
        let (edit_operation, edit_version) = stage_content_edit(
            &fixture,
            &context,
            file.item_id,
            initial,
            "before.txt",
            edited_bytes,
        )
        .await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(remote.published_candidates().len(), 1);

        // Settle the unrelated create first, then interrupt before the
        // content-only edit. Its recovery overlay must not adopt the peer's
        // new name as though Explorer had already reached it.
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("captured-create.txt"),
                        apply::file_identity(fixture.workspace, created, create_version),
                    ))
                    .is_none()
            );
        });
        INTERRUPT_AFTER_RECOVERY.with(|slot| {
            assert!(slot.borrow_mut().replace(create_operation).is_none());
        });
        assert!(matches!(
            run_round(&context, true).await,
            Err(PublishError::LocalApply(
                "the candidate recovery was interrupted"
            ))
        ));
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, edit_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PublishUnknown
        );
        assert!(fixture.root.join("before.txt").exists());
        assert!(!fixture.root.join("peer.txt").exists());
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("peer.txt"),
                        apply::file_identity(fixture.workspace, file.item_id, edit_version),
                    ))
                    .is_none()
            );
        });

        FAIL_PUBLICATION_MARK.with(|fail| fail.set(true));
        assert!(matches!(
            run_round(&context, true).await,
            Err(PublishError::LocalApply(
                "the publication conversion was interrupted"
            ))
        ));
        assert!(!fixture.root.join("before.txt").exists());
        assert!(fixture.root.join("peer.txt").exists());
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("peer.txt"),
                        apply::file_identity(fixture.workspace, file.item_id, edit_version),
                    ))
                    .is_none()
            );
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(
            recovered.applied_local_actions, 0,
            "the completed rename is reused; only the interrupted conversion retries"
        );
        assert!(!fixture.root.join("before.txt").exists());
        assert_eq!(
            std::fs::read(fixture.root.join("peer.txt")).unwrap(),
            edited_bytes
        );
        assert_eq!(remote.bytes_of("peer.txt").unwrap().as_ref(), edited_bytes);
        assert_eq!(remote.published_candidates().len(), 1);
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        let edited = sealed.get(file.item_id).unwrap();
        assert_eq!(edited.name, "peer.txt");
        assert_eq!(edited.content_version_id, Some(edit_version));
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_mixed_candidate_reopen_selects_final_capture_from_whole_group() {
        let mut fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (item, create_operation, create_version) =
            stage_new_file(&fixture, &context, initial, "superseded.txt", b"create v1").await;
        let final_bytes = b"edit v2 selected";
        let (edit_operation, edit_version) = stage_content_edit(
            &fixture,
            &context,
            item,
            initial,
            "superseded.txt",
            final_bytes,
        )
        .await;
        assert_ne!(create_version, edit_version);
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let candidate_id = candidates[0].commit.commit_id;
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, edit_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parked.state, OutboxState::PublishUnknown);
        let candidate = committed_candidate_view(&context, &parked, candidate_id)
            .await
            .unwrap();
        assert_eq!(
            candidate.get(item).unwrap().content_version_id,
            Some(edit_version),
            "both captures committed together with v2 selected"
        );

        // Reopen with the original create on the MetadataReady side and the
        // final edit still parked. Recovery must select v2 from the whole
        // candidate rather than trying to prove v1 in a one-entry sub-group.
        let create_parked = fixture
            .account
            .outbox_entry(fixture.connection, create_operation)
            .await
            .unwrap()
            .unwrap();
        let create_bundle = create_parked.candidate_head_json.clone().unwrap();
        let create_etag = create_parked.expected_etag.clone().unwrap();
        drop(context);
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let create_parked = fixture
            .account
            .outbox_entry(fixture.connection, create_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(create_parked.state, OutboxState::PublishUnknown);
        let create_ready = fixture
            .account
            .transition_outbox(
                fixture.connection,
                create_operation,
                OutboxTransition::MetadataReady {
                    candidate_commit: candidate_id,
                    candidate_head_json: create_bundle,
                    expected_etag: create_etag,
                },
            )
            .await
            .unwrap();
        assert_eq!(create_ready.state, OutboxState::MetadataReady);
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, edit_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PublishUnknown
        );
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        // Interrupt recovery itself after the superseded create closes but
        // before the final edit is marked. The next active-only scan contains
        // no create row; recovery must reload that completed evidence through
        // the candidate identity rather than treating the plain file as a new
        // occupant.
        INTERRUPT_AFTER_RECOVERY.with(|slot| {
            assert!(slot.borrow_mut().replace(create_operation).is_none());
        });
        assert!(matches!(
            run_round(&context, true).await,
            Err(PublishError::LocalApply(
                "the candidate recovery was interrupted"
            ))
        ));
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, create_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, edit_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PublishUnknown
        );
        drop(context);
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("superseded.txt"),
                        apply::file_identity(fixture.workspace, item, edit_version),
                    ))
                    .is_none()
            );
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.applied_local_actions, 0);
        assert_eq!(recovered.published_operations, vec![edit_operation]);
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert_eq!(remote.published_candidates().len(), 1);
        assert_eq!(
            std::fs::read(fixture.root.join("superseded.txt")).unwrap(),
            final_bytes
        );
        assert_eq!(
            remote.bytes_of("superseded.txt").unwrap().as_ref(),
            final_bytes
        );
        let original = fixture
            .account
            .outbox_entry(fixture.connection, create_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            original.state,
            OutboxState::Complete,
            "the superseded create closes only as bookkeeping"
        );
        let selected = fixture
            .account
            .outbox_entry(fixture.connection, edit_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(selected.state, OutboxState::LocalApplyPending);
        let active = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].operation_id, edit_operation);
        apply::complete_publication(&fixture.account, fixture.connection, edit_operation)
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "closing v1 did not manufacture a follow-up after v2 completed"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_create_delete_reopen_closes_capture_without_materializing() {
        let mut fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (item, create_operation, create_version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "deleted-before-recovery.txt",
            b"captured then deleted",
        )
        .await;
        std::fs::remove_file(fixture.root.join("deleted-before-recovery.txt")).unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, item, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(item),
            Some(initial),
            None,
            observation.generation,
            &SyncIntent::Delete {
                item_id: *item.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(remote.published_candidates().len(), 1);
        for operation in [create_operation, delete_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::PublishUnknown
            );
        }

        drop(context);
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.applied_local_actions, 0);
        assert_eq!(recovered.published_operations.len(), 2);
        assert!(!fixture.root.join("deleted-before-recovery.txt").exists());
        assert!(remote.bytes_of("deleted-before-recovery.txt").is_none());
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, create_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "the final tombstone retires the superseded capture"
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, delete_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::LocalApplyPending
        );
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty(),
            "a committed create/delete tombstone materializes no placeholder"
        );
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        let tombstone = sealed.get(item).unwrap();
        assert!(tombstone.deleted);
        assert_eq!(tombstone.content_version_id, Some(create_version));
        assert_eq!(tombstone.deletion_operation, Some(delete_operation));
        apply::complete_publication(&fixture.account, fixture.connection, delete_operation)
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_parent_delete_reopen_closes_captured_child() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        let directory = ItemId::new();
        let directory_operation = OperationId::new();
        std::fs::create_dir(fixture.root.join("folder")).unwrap();
        let directory_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: directory,
            parent_id: Some(fixture.root_item),
            name: "folder".to_owned(),
            name_key: "folder".to_owned(),
            kind: hfdrive_state::ItemKind::Directory,
            revision: directory_operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({}),
        };
        let directory_entry = intent_entry(
            fixture.connection,
            directory_operation,
            Some(directory),
            Some(initial),
            None,
            1,
            &SyncIntent::Create {
                item_id: *directory.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "folder".to_owned(),
                kind: crate::sync::outbox::IntentKind::Directory,
                content: None,
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(Some(directory_row), directory_entry, None)
            .await
            .unwrap();

        let child = ItemId::new();
        let child_operation = OperationId::new();
        let child_version = VersionId::new();
        let child_bytes = b"captured child";
        std::fs::write(fixture.root.join("folder/child.txt"), child_bytes).unwrap();
        let child_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: child,
            parent_id: Some(directory),
            name: "child.txt".to_owned(),
            name_key: "child.txt".to_owned(),
            kind: hfdrive_state::ItemKind::File,
            revision: child_operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": child_bytes.len() }),
        };
        let child_entry = intent_entry(
            fixture.connection,
            child_operation,
            Some(child),
            Some(initial),
            None,
            1,
            &SyncIntent::Create {
                item_id: *child.as_uuid(),
                parent_id: *directory.as_uuid(),
                name: "child.txt".to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *child_version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(Some(child_row), child_entry, None)
            .await
            .unwrap();
        let child_entry = fixture
            .account
            .outbox_entry(fixture.connection, child_operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(&context, &child_entry).await.unwrap();

        // Only the directory has a delete intent. Core assigns its operation
        // to every descendant tombstone, including the captured child.
        std::fs::remove_dir_all(fixture.root.join("folder")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, directory, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete_entry = intent_entry(
            fixture.connection,
            delete_operation,
            Some(directory),
            Some(initial),
            None,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *directory.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete_entry, None)
            .await
            .unwrap();
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(remote.published_candidates().len(), 1);

        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.applied_local_actions, 0);
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, child_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "the ancestor operation proves the child's final tombstone"
        );
        assert!(!fixture.root.join("folder").exists());
        assert!(remote.bytes_of("folder/child.txt").is_none());
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        let child_tombstone = sealed.get(child).unwrap();
        assert!(child_tombstone.deleted);
        assert_eq!(child_tombstone.content_version_id, Some(child_version));
        assert_eq!(child_tombstone.deletion_operation, Some(delete_operation));
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn quarantined_dependency_group_does_not_block_unrelated_replacement() {
        let workspace = WorkspaceId::new();
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let photos = item_record(
            ItemId::new(),
            Some(root.item_id),
            "Photos",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let blocked = item_record(
            ItemId::new(),
            Some(photos.item_id),
            "a.jpg",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let unrelated = item_record(
            ItemId::new(),
            Some(root.item_id),
            "other.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let blocked_operation = OperationId::new();
        let unrelated_operation = OperationId::new();
        let blocked_final = ItemRecord {
            content_version_id: Some(VersionId::new()),
            item_revision: blocked_operation,
            content_operation: blocked_operation,
            ..blocked.clone()
        };
        let unrelated_final = ItemRecord {
            content_version_id: Some(VersionId::new()),
            item_revision: unrelated_operation,
            content_operation: unrelated_operation,
            ..unrelated.clone()
        };
        let mut planned = planned_round(
            workspace,
            vec![
                hfdrive_core::reconcile::RemoteOp {
                    record: blocked_final,
                    change: format::ChangeKind::Content,
                    old_revision: Some(blocked.item_revision),
                },
                hfdrive_core::reconcile::RemoteOp {
                    record: unrelated_final,
                    change: format::ChangeKind::Content,
                    old_revision: Some(unrelated.item_revision),
                },
            ],
        );
        planned.outcomes = vec![
            (blocked_operation, plan::IntentOutcomeKind::Published),
            (unrelated_operation, plan::IntentOutcomeKind::Published),
        ];
        planned.plan.intents = vec![
            hfdrive_core::reconcile::IntentOutcome {
                operation_id: blocked_operation,
                item_id: blocked.item_id,
                outcome: hfdrive_core::reconcile::IntentOutcomeKind::Published,
                conflict_id: None,
            },
            hfdrive_core::reconcile::IntentOutcome {
                operation_id: unrelated_operation,
                item_id: unrelated.item_id,
                outcome: hfdrive_core::reconcile::IntentOutcomeKind::Published,
                conflict_id: None,
            },
        ];
        let sources = PlanSources {
            base: Arc::new(
                CatalogView::new(vec![
                    item_state(&root),
                    item_state(&photos),
                    item_state(&blocked),
                    item_state(&unrelated),
                ])
                .unwrap(),
            ),
            remote: Arc::new(
                CatalogView::new(vec![
                    item_state(&root),
                    item_state(&photos),
                    item_state(&blocked),
                    item_state(&unrelated),
                ])
                .unwrap(),
            ),
            intents: Vec::new(),
        };
        let quarantined =
            BTreeSet::from([
                hfdrive_core::storage::OrdinaryPath::new("Photos".to_owned()).unwrap(),
            ]);

        exclude_quarantined_operations(&mut planned, &sources, &quarantined).unwrap();

        assert_eq!(planned.plan.remote_ops.len(), 1);
        assert_eq!(planned.plan.remote_ops[0].record.item_id, unrelated.item_id);
        assert_eq!(planned.outcomes.len(), 1);
        assert_eq!(planned.outcomes[0].0, unrelated_operation);
        assert!(planned.retain_base.contains(&blocked.item_id));
        assert!(!planned.retain_base.contains(&unrelated.item_id));
        let batches = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap();
        assert_eq!(batches[0].remote_ops[0].record.item_id, unrelated.item_id);
    }

    #[test]
    fn recovery_only_defers_pending_move_then_peer_edit_follows_move() {
        let workspace = WorkspaceId::new();
        let root_id = ItemId::new();
        let item = ItemId::new();
        let old_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let move_operation = OperationId::new();
        let old_version = VersionId::new();
        let peer_version = VersionId::new();
        let root = item_record(root_id, None, "", ItemKind::Directory, None, old_revision);
        let old = item_record(
            item,
            Some(root_id),
            "x.txt",
            ItemKind::File,
            Some(old_version),
            old_revision,
        );
        let peer = ItemRecord {
            item_revision: peer_revision,
            content_version_id: Some(peer_version),
            content_operation: peer_revision,
            ..old.clone()
        };
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &old,
            Some(hfdrive_core::storage::Sha256Digest::of(b"old")),
            Some(3),
        )
        .unwrap();
        let peer_state = hfdrive_core::reconcile::ItemState::from_record(
            &peer,
            Some(hfdrive_core::storage::Sha256Digest::of(b"peer")),
            Some(4),
        )
        .unwrap();
        let mut recovery = planned_round(workspace, Vec::new());
        recovery
            .plan
            .local_actions
            .push(hfdrive_core::reconcile::LocalAction {
                action_id: ActionId::new(),
                item_id: item,
                action: hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder,
                expected: Some(old_state.clone()),
                target: Some(peer_state.clone()),
                local_alias: None,
            });
        defer_recovery_only_items(&mut recovery, &HashSet::from([item]));
        assert!(recovery.plan.local_actions.is_empty());
        assert!(recovery.retain_base.contains(&item));

        let base = Arc::new(CatalogView::new(vec![item_state(&root), old_state.clone()]).unwrap());
        let remote =
            Arc::new(CatalogView::new(vec![item_state(&root), peer_state.clone()]).unwrap());
        let intents = vec![hfdrive_core::reconcile::LocalIntent {
            operation_id: move_operation,
            item_id: item,
            origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
            observed_generation: 2,
            change: hfdrive_core::reconcile::LocalChange::Move {
                parent_id: root_id,
                name: "y.txt".to_owned(),
            },
        }];
        let input = hfdrive_core::reconcile::ReconcileInput {
            workspace_id: workspace,
            mode: ReconcileMode::Writable,
            base: &base,
            local: &intents,
            remote: &remote,
            ntfs: &hfdrive_core::reconcile::OrdinalIgnoreCase,
        };
        let plan = hfdrive_core::reconcile::reconcile(
            &input,
            &mut hfdrive_core::reconcile::DeterministicIds::new(*workspace.as_uuid()),
        )
        .unwrap();
        assert!(!plan.local_actions.iter().any(|action| {
            action.action == hfdrive_core::reconcile::LocalActionKind::DeletePlaceholder
        }));
        let update = plan
            .local_actions
            .iter()
            .find(|action| {
                action.action == hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder
            })
            .expect("the peer edit applies after the deferred move");
        assert_eq!(update.target.as_ref().unwrap().name, "y.txt");
        assert_eq!(
            update.target.as_ref().unwrap().content_version_id,
            Some(peer_version)
        );
    }

    #[test]
    fn recovery_defers_pending_directory_move_descendants_and_bases() {
        let workspace = WorkspaceId::new();
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let directory = item_record(
            ItemId::new(),
            Some(root.item_id),
            "old",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let child = item_record(
            ItemId::new(),
            Some(directory.item_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let child_state = hfdrive_core::reconcile::ItemState::from_record(
            &child,
            Some(hfdrive_core::storage::Sha256Digest::of(b"peer")),
            Some(4),
        )
        .unwrap();
        let base = CatalogView::new(vec![
            item_state(&root),
            item_state(&directory),
            child_state.clone(),
        ])
        .unwrap();
        let remote = CatalogView::new(vec![
            item_state(&root),
            item_state(&directory),
            child_state.clone(),
        ])
        .unwrap();
        let mut deferred = HashSet::from([directory.item_id]);
        defer_pending_move_subtrees(
            &base,
            &remote,
            &HashSet::from([directory.item_id]),
            &mut deferred,
        );
        assert!(deferred.contains(&child.item_id));

        let mut planned = planned_round(workspace, Vec::new());
        planned
            .plan
            .local_actions
            .push(hfdrive_core::reconcile::LocalAction {
                action_id: ActionId::new(),
                item_id: child.item_id,
                action: hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder,
                expected: Some(child_state.clone()),
                target: Some(child_state),
                local_alias: None,
            });
        defer_recovery_only_items(&mut planned, &deferred);
        assert!(planned.plan.local_actions.is_empty());
        assert!(planned.retain_base.contains(&directory.item_id));
        assert!(planned.retain_base.contains(&child.item_id));
    }

    #[test]
    fn executor_deletes_old_path_child_before_directory_rename() {
        let connection = ConnectionId::new();
        let directory = ItemId::new();
        let child = ItemId::new();
        let rename_id = ActionId::new();
        let delete_id = ActionId::new();
        let row = |action_id, item_id, kind, path: &str| LocalAction {
            connection_id: connection,
            action_id,
            item_id: Some(item_id),
            kind,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: Some(std::path::PathBuf::from(path)),
            target_path: None,
            recovery_path: None,
            state: LocalActionState::Pending,
        };
        let mut rename = row(rename_id, directory, StateActionKind::Rename, "old");
        rename.target_path = Some(std::path::PathBuf::from("new"));
        let delete = row(
            delete_id,
            child,
            StateActionKind::DeletePlaceholder,
            "old/child.txt",
        );
        let mut actions = VecDeque::from([rename, delete]);

        plan::order_replay_dependencies(&mut actions);

        assert_eq!(actions[0].action_id, delete_id);
        assert_eq!(actions[1].action_id, rename_id);
    }

    #[tokio::test]
    async fn equal_timestamp_replay_vacates_conflict_before_peer_create() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let copy = ItemId::new();
        let peer = ItemId::new();
        let copy_version = VersionId::new();
        let peer_version = VersionId::new();
        let copy_record = item_record(
            copy,
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(copy_version),
            OperationId::new(),
        );
        let peer_record = item_record(
            peer,
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(peer_version),
            OperationId::new(),
        );
        for record in [&copy_record, &peer_record] {
            fixture
                .account
                .upsert_item(plan::target_registry_item(
                    fixture.connection,
                    &item_state(record),
                    &[],
                ))
                .await
                .unwrap();
        }
        std::fs::write(fixture.root.join("same.txt"), b"local").unwrap();
        let live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("same.txt"))
                .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                copy,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let create_id = ActionId::new();
        let rename_id = ActionId::new();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id: create_id,
                item_id: Some(peer),
                kind: StateActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: None,
                new_version: Some(peer_version),
                source_path: None,
                target_path: Some(std::path::PathBuf::from("same.txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id: rename_id,
                item_id: Some(copy),
                kind: StateActionKind::Rename,
                expected_file_id: Some(hex_file_id(&live.identity.file_id)),
                expected_generation: Some(observation.generation),
                expected_usn: live.usn.and_then(|usn| u64::try_from(usn).ok()),
                old_version: Some(copy_version),
                new_version: Some(copy_version),
                source_path: Some(std::path::PathBuf::from("same.txt")),
                target_path: Some(std::path::PathBuf::from("same (conflict).txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();
        let raw = rusqlite::Connection::open(database).unwrap();
        raw.execute(
            "UPDATE local_actions SET created_at_ms = 42 WHERE connection_id = ?1",
            rusqlite::params![fixture.connection.as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);
        CREATE_TARGET.with(|expectation| {
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: 4,
                directory: false,
                identity: Some(apply::file_identity(fixture.workspace, peer, peer_version)),
            });
        });

        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 2,
                requeued: 0,
            }
        );

        assert_eq!(
            std::fs::read(fixture.root.join("same (conflict).txt")).unwrap(),
            b"local"
        );
        assert!(fixture.root.join("same.txt").exists());
        let mut names: Vec<String> = std::fs::read_dir(&fixture.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["same (conflict).txt", "same.txt"]);
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "the peer create never turns the occupied path into a third local intent"
        );
        assert!(CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn interrupted_directory_rename_deletes_child_at_relocated_path() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let child = ItemId::new();
        let version = VersionId::new();
        std::fs::create_dir(fixture.root.join("old")).unwrap();
        std::fs::write(fixture.root.join("old/child.txt"), b"peer deleted").unwrap();
        let before = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("old/child.txt"),
        )
        .unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, child, None)
            .await
            .unwrap();
        std::fs::rename(fixture.root.join("old"), fixture.root.join("new")).unwrap();
        let action_id = ActionId::new();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(child),
                kind: StateActionKind::DeletePlaceholder,
                expected_file_id: Some(hex_file_id(&before.identity.file_id)),
                expected_generation: Some(observation.generation),
                expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
                old_version: Some(version),
                new_version: None,
                source_path: Some(std::path::PathBuf::from("old/child.txt")),
                target_path: Some(std::path::PathBuf::from("new/child.txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();

        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 1,
                requeued: 0,
            }
        );
        assert!(!fixture.root.join("new/child.txt").exists());
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Applied
        );
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn obsolete_capture_retires_only_against_completed_descendant_version() {
        let connection = ConnectionId::new();
        let item = ItemId::new();
        let old_version = VersionId::new();
        let descendant_version = VersionId::new();
        let current = hfdrive_core::reconcile::ItemState::from_record(
            &item_record(
                item,
                Some(ItemId::new()),
                "edited.txt",
                ItemKind::File,
                Some(descendant_version),
                OperationId::new(),
            ),
            Some(hfdrive_core::storage::Sha256Digest::of(b"peer descendant")),
            Some(15),
        )
        .unwrap();
        let action = |version| LocalAction {
            connection_id: connection,
            action_id: ActionId::new(),
            item_id: Some(item),
            kind: StateActionKind::UpdatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: Some(version),
            source_path: None,
            target_path: None,
            recovery_path: None,
            state: LocalActionState::Applied,
        };
        assert!(!applied_action_proves_current(
            &action(old_version),
            &current,
            item
        ));
        for completion in [LocalActionState::Applied, LocalActionState::Recovered] {
            let mut completed = action(descendant_version);
            completed.state = completion;
            assert!(applied_action_proves_current(&completed, &current, item));
        }
        let mut requeued = action(descendant_version);
        requeued.state = LocalActionState::Requeued;
        assert!(!applied_action_proves_current(&requeued, &current, item));
    }

    #[tokio::test]
    async fn one_recovered_proof_reads_only_its_transition_with_large_history() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let version = VersionId::new();
        let current = hfdrive_core::reconcile::ItemState::from_record(
            &item_record(
                item,
                Some(fixture.root_item),
                "current.txt",
                ItemKind::File,
                Some(version),
                OperationId::new(),
            ),
            Some(hfdrive_core::storage::Sha256Digest::of(b"current")),
            Some(7),
        )
        .unwrap();
        let action_id = ActionId::new();
        let mut planned = planned_round(fixture.workspace, Vec::new());
        planned
            .plan
            .local_actions
            .push(hfdrive_core::reconcile::LocalAction {
                action_id,
                item_id: item,
                action: hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder,
                expected: None,
                target: Some(current.clone()),
                local_alias: None,
            });
        let row = |id, row_item, row_version| LocalAction {
            connection_id: fixture.connection,
            action_id: id,
            item_id: Some(row_item),
            kind: StateActionKind::UpdatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: Some(row_version),
            source_path: None,
            target_path: None,
            recovery_path: None,
            state: LocalActionState::Applied,
        };
        for _ in 0..256 {
            fixture
                .account
                .record_local_action(row(ActionId::new(), ItemId::new(), VersionId::new()))
                .await
                .unwrap();
        }
        fixture
            .account
            .record_local_action(row(action_id, item, version))
            .await
            .unwrap();
        take_action_proof_queries();

        assert!(
            applied_descendant_proof(&context, &planned.plan, &current, item)
                .await
                .unwrap()
        );
        assert_eq!(take_action_proof_queries(), 1);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn recovered_equal_bytes_newer_version_marks_selected_identity_without_history() {
        for deferred_conversion in [false, true] {
            let fixture = connection_fixture().await;
            let old_commit = CommitId::new();
            let current_commit = CommitId::new();
            let old_revision = OperationId::new();
            let current_revision = OperationId::new();
            let old_version = VersionId::new();
            let current_version = VersionId::new();
            let item = ItemId::new();
            let bytes = b"same B bytes after B-C-B";
            let root = item_record(
                fixture.root_item,
                None,
                "",
                ItemKind::Directory,
                None,
                old_revision,
            );
            let old_record = item_record(
                item,
                Some(fixture.root_item),
                "equal.txt",
                ItemKind::File,
                Some(old_version),
                old_revision,
            );
            let current_record = ItemRecord {
                item_revision: current_revision,
                content_version_id: Some(current_version),
                content_operation: current_revision,
                location_operation: current_revision,
                ..old_record.clone()
            };
            let digest = hfdrive_core::storage::Sha256Digest::of(bytes);
            let old_state = hfdrive_core::reconcile::ItemState::from_record(
                &old_record,
                Some(digest),
                Some(bytes.len() as u64),
            )
            .unwrap();
            let current_state = hfdrive_core::reconcile::ItemState::from_record(
                &current_record,
                Some(digest),
                Some(bytes.len() as u64),
            )
            .unwrap();
            let candidate =
                Arc::new(CatalogView::new(vec![item_state(&root), old_state.clone()]).unwrap());
            let committed =
                Arc::new(CatalogView::new(vec![item_state(&root), current_state.clone()]).unwrap());
            let (metadata, catalog_root, head) = committed_catalog(
                fixture.workspace,
                current_commit,
                &[root.clone(), current_record],
            )
            .await;
            let remote = HeadOnlyRemote {
                head: Some(head.clone()),
                records: metadata,
                ..Default::default()
            };
            record_common_bases(
                &fixture.account,
                fixture.connection,
                old_commit,
                &[root, old_record],
            )
            .await
            .unwrap();
            fixture
                .account
                .set_baseline(fixture.connection, BaselineKind::Applied, Some(old_commit))
                .await
                .unwrap();
            fixture
                .account
                .upsert_item(plan::target_registry_item(
                    fixture.connection,
                    &old_state,
                    &[],
                ))
                .await
                .unwrap();
            std::fs::write(fixture.root.join("equal.txt"), bytes).unwrap();
            let observation = fixture
                .account
                .bump_observation(fixture.connection, item, None)
                .await
                .unwrap();
            let operation = OperationId::new();
            let version_body = version_content_metadata(fixture.workspace, old_version, bytes);
            let version_record = format::from_version_bytes(&version_body).unwrap();
            let entry = intent_entry(
                fixture.connection,
                operation,
                Some(item),
                Some(old_commit),
                None,
                observation.generation,
                &SyncIntent::Content {
                    item_id: *item.as_uuid(),
                    content: PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *old_version.as_uuid(),
                        modified_at: "2026-12-04T00:00:00Z".to_owned(),
                    },
                },
            )
            .unwrap();
            fixture.account.record_outbox(entry).await.unwrap();
            let object = ObjectRef {
                key: version_record.object_key,
                sha256: version_record.sha256,
                size: version_record.size,
                xet_file_id: version_record.xet_file_id.unwrap(),
            };
            let snapshot_id = SnapshotId::new();
            let snapshot_path = fixture.directory.path().join("equal-capture.snap");
            std::fs::write(&snapshot_path, bytes).unwrap();
            fixture
                .account
                .begin_snapshot(fixture.connection, snapshot_id, snapshot_path)
                .await
                .unwrap();
            fixture
                .account
                .bind_snapshot_operation(fixture.connection, snapshot_id, operation)
                .await
                .unwrap();
            fixture
                .account
                .complete_snapshot(fixture.connection, snapshot_id, bytes.len() as u64, digest)
                .await
                .unwrap();
            let candidate_head_json = to_json(&CandidateBundle {
                head: to_json(&head_record(
                    fixture.workspace,
                    fixture.root_item,
                    old_commit,
                ))
                .unwrap(),
                commit: to_json(&commit_record(
                    fixture.workspace,
                    old_commit,
                    catalog_root.digest(),
                ))
                .unwrap(),
                versions: Vec::new(),
            })
            .unwrap();
            for transition in [
                OutboxTransition::SnapshotReady { snapshot_id },
                OutboxTransition::PayloadReady { object_ref: object },
                OutboxTransition::MetadataReady {
                    candidate_commit: old_commit,
                    candidate_head_json,
                    expected_etag: "\"fixture\"".to_owned(),
                },
                OutboxTransition::Published,
                OutboxTransition::LocalApplyPending,
            ] {
                fixture
                    .account
                    .transition_outbox(fixture.connection, operation, transition)
                    .await
                    .unwrap();
            }
            let entry = fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap();
            let live = hfdrive_windows::filesystem::volume::query_file_state(
                &fixture.root.join("equal.txt"),
            )
            .unwrap();
            save_journal(
                &fixture.account,
                fixture.connection,
                operation,
                &PayloadCheckpoints {
                    capture: Some(CaptureEvidence {
                        volume_serial_number: live.identity.volume_serial_number,
                        file_id: live.identity.file_id,
                        size: live.size,
                        last_write_time_100ns: live.last_write_time_100ns,
                        usn: live.usn,
                    }),
                    ..Default::default()
                },
                TransferState::Succeeded,
            )
            .await
            .unwrap();
            let scheduler = crate::scheduler::Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
            let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
            let planned = planned_round(fixture.workspace, Vec::new());
            let marks = RecoveredMarks::from([(
                operation,
                RecoveredMark {
                    entry,
                    item,
                    candidate,
                    deferred_conversion,
                },
            )]);
            MARK_TARGET.with(|expected| {
                assert!(
                    expected
                        .borrow_mut()
                        .replace((
                            fixture.root.join("equal.txt"),
                            apply::file_identity(fixture.workspace, item, current_version),
                        ))
                        .is_none()
                );
            });
            take_action_proof_queries();

            finish_remote_application(
                &context,
                &[],
                &planned,
                &committed,
                RemoteViewKey {
                    connection: fixture.connection,
                    workspace: fixture.workspace,
                    commit: current_commit,
                    catalog_root,
                },
                &head,
                &mut RoundOutcome::default(),
                &marks,
            )
            .await
            .unwrap();

            assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
            assert_eq!(
                take_action_proof_queries(),
                0,
                "equal bytes need no descendant action proof or history scan"
            );
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete,
                "the selected-version identity proof retires the obsolete capture"
            );
            let sealed = fixture
                .account
                .get_common_base(fixture.connection, item, current_commit)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                format::from_item_record_bytes(sealed.item_json.as_bytes())
                    .unwrap()
                    .content_version_id,
                Some(current_version)
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn completed_capture_conversion_restarts_before_observation_cursor_update() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let version = VersionId::new();
        let operation = OperationId::new();
        let bytes = b"published bytes before the cursor interruption";
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let record = item_record(
            item,
            Some(fixture.root_item),
            "converted.txt",
            ItemKind::File,
            Some(version),
            operation,
        );
        let state = hfdrive_core::reconcile::ItemState::from_record(
            &record,
            Some(hfdrive_core::storage::Sha256Digest::of(bytes)),
            Some(bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(fixture.connection, &state, &[]))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("converted.txt"), bytes).unwrap();
        let live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("converted.txt"),
        )
        .unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, item, Some(0))
            .await
            .unwrap();
        let version_body = version_content_metadata(fixture.workspace, version, bytes);
        let version_record = format::from_version_bytes(&version_body).unwrap();
        let object = ObjectRef {
            key: version_record.object_key,
            sha256: version_record.sha256,
            size: version_record.size,
            xet_file_id: version_record.xet_file_id.unwrap(),
        };
        let mut entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            observation.generation,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "converted.txt".to_owned(),
                kind: IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        entry.object_ref = Some(object);
        fixture.account.record_outbox(entry.clone()).await.unwrap();
        save_journal(
            &fixture.account,
            fixture.connection,
            operation,
            &PayloadCheckpoints {
                capture: Some(CaptureEvidence {
                    volume_serial_number: live.identity.volume_serial_number,
                    file_id: live.identity.file_id,
                    size: live.size,
                    last_write_time_100ns: live.last_write_time_100ns,
                    // The conversion changed this USN before the process
                    // stopped; the durable evidence still names the old one.
                    usn: live.usn.map(|usn| usn - 1),
                }),
                ..Default::default()
            },
            TransferState::Succeeded,
        )
        .await
        .unwrap();
        let committed = CatalogView::new(vec![item_state(&root), state]).unwrap();
        let planned = planned_round(fixture.workspace, Vec::new());
        CONVERTED_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((
                        fixture.root.join("converted.txt"),
                        apply::file_identity(fixture.workspace, item, version),
                    ))
                    .is_none()
            );
        });

        mark_capture_in_sync(&context, &entry, item, &planned.plan, &committed, &[])
            .await
            .unwrap();

        CONVERTED_TARGET.with(|target| {
            assert!(target.borrow_mut().take().is_some());
        });
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap()
                .observed_usn,
            live.usn.and_then(|usn| u64::try_from(usn).ok()),
            "the already-converted identity and bytes complete the interrupted cursor update"
        );
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn losing_content_capture_resolves_to_conflict_copy_not_peer_winner() {
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let original = ItemId::new();
        let local_operation = OperationId::new();
        let peer_operation = OperationId::new();
        let local_version = VersionId::new();
        let peer_version = VersionId::new();
        let winner = item_record(
            original,
            Some(root.item_id),
            "same.txt",
            ItemKind::File,
            Some(peer_version),
            peer_operation,
        );
        let copy = item_record(
            ItemId::new(),
            Some(root.item_id),
            "same (conflict 01234567).txt",
            ItemKind::File,
            Some(local_version),
            local_operation,
        );
        let candidate = CatalogView::new(vec![
            item_state(&root),
            hfdrive_core::reconcile::ItemState::from_record(
                &winner,
                Some(hfdrive_core::storage::Sha256Digest::of(b"peer")),
                Some(4),
            )
            .unwrap(),
            hfdrive_core::reconcile::ItemState::from_record(
                &copy,
                Some(hfdrive_core::storage::Sha256Digest::of(b"local")),
                Some(5),
            )
            .unwrap(),
        ])
        .unwrap();
        assert_eq!(
            committed_capture_state(
                &candidate,
                original,
                local_operation,
                Some(local_operation),
                local_version,
                hfdrive_core::storage::Sha256Digest::of(b"local"),
                5,
            )
            .unwrap()
            .item_id,
            copy.item_id
        );
        assert_ne!(copy.item_id, original);
    }

    #[test]
    fn equal_byte_move_and_edit_capture_uses_the_winning_name_owner() {
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let original = ItemId::new();
        let local_operation = OperationId::new();
        let peer_content = OperationId::new();
        let local_version = VersionId::new();
        let selected_version = VersionId::new();
        let mut selected = item_record(
            original,
            Some(root.item_id),
            "local-winning-name.txt",
            ItemKind::File,
            Some(selected_version),
            peer_content,
        );
        selected.location_operation = local_operation;
        let candidate = CatalogView::new(vec![
            item_state(&root),
            hfdrive_core::reconcile::ItemState::from_record(
                &selected,
                Some(hfdrive_core::storage::Sha256Digest::of(b"equal")),
                Some(5),
            )
            .unwrap(),
        ])
        .unwrap();

        assert_eq!(
            committed_capture_state(
                &candidate,
                original,
                local_operation,
                Some(local_operation),
                local_version,
                hfdrive_core::storage::Sha256Digest::of(b"equal"),
                5,
            )
            .unwrap()
            .item_id,
            original
        );
    }

    #[test]
    fn losing_rename_with_shared_content_binds_the_conflict_copy() {
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let original = ItemId::new();
        let copy = ItemId::new();
        let local_operation = OperationId::new();
        let peer_location = OperationId::new();
        let selected_version = VersionId::new();
        let mut winner = item_record(
            original,
            Some(root.item_id),
            "peer.txt",
            ItemKind::File,
            Some(selected_version),
            local_operation,
        );
        winner.location_operation = peer_location;
        let mut preserved = item_record(
            copy,
            Some(root.item_id),
            "local (conflict 01234567).txt",
            ItemKind::File,
            Some(selected_version),
            local_operation,
        );
        preserved.location_operation = local_operation;
        let state = |record| {
            hfdrive_core::reconcile::ItemState::from_record(
                record,
                Some(hfdrive_core::storage::Sha256Digest::of(b"shared")),
                Some(6),
            )
            .unwrap()
        };
        let candidate =
            CatalogView::new(vec![item_state(&root), state(&winner), state(&preserved)]).unwrap();

        assert_eq!(
            committed_capture_state(
                &candidate,
                original,
                local_operation,
                Some(local_operation),
                selected_version,
                hfdrive_core::storage::Sha256Digest::of(b"shared"),
                6,
            )
            .unwrap()
            .item_id,
            copy
        );
    }

    #[test]
    fn separate_move_and_edit_capture_uses_the_recorded_conflict_location() {
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let original = ItemId::new();
        let copy = ItemId::new();
        let move_operation = OperationId::new();
        let edit_operation = OperationId::new();
        let peer_location = OperationId::new();
        let selected_version = VersionId::new();
        let mut winner = item_record(
            original,
            Some(root.item_id),
            "peer.txt",
            ItemKind::File,
            Some(selected_version),
            edit_operation,
        );
        winner.location_operation = peer_location;
        let mut preserved = item_record(
            copy,
            Some(root.item_id),
            "local (conflict 01234567).txt",
            ItemKind::File,
            Some(selected_version),
            edit_operation,
        );
        preserved.location_operation = move_operation;
        let state = |record| {
            hfdrive_core::reconcile::ItemState::from_record(
                record,
                Some(hfdrive_core::storage::Sha256Digest::of(b"shared")),
                Some(6),
            )
            .unwrap()
        };
        let candidate =
            CatalogView::new(vec![item_state(&root), state(&winner), state(&preserved)]).unwrap();

        assert_eq!(
            committed_capture_state(
                &candidate,
                original,
                edit_operation,
                Some(move_operation),
                selected_version,
                hfdrive_core::storage::Sha256Digest::of(b"shared"),
                6,
            )
            .unwrap()
            .item_id,
            copy,
            "the edit alone names both equal-byte records; the separately recorded move names the physical conflict copy"
        );
    }

    #[tokio::test]
    async fn recovered_rename_identity_is_stable_across_replanning() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let original = ItemId::new();
        let copy = ItemId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let physical = item_record(
            copy,
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(version),
            operation,
        );
        let target = ItemRecord {
            name: "same (conflict 01234567).txt".to_owned(),
            ..physical.clone()
        };
        let state = |record| {
            hfdrive_core::reconcile::ItemState::from_record(
                record,
                Some(hfdrive_core::storage::Sha256Digest::of(b"local")),
                Some(5),
            )
            .unwrap()
        };
        let physical_state = state(&physical);
        let target_state = state(&target);
        let committed = CatalogView::new(vec![item_state(&root), target_state.clone()]).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(original),
            None,
            None,
            1,
            &SyncIntent::Move {
                item_id: *original.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "same.txt".to_owned(),
            },
        )
        .unwrap();
        let marks = RecoveredMarks::from([(
            operation,
            RecoveredMark {
                entry,
                item: copy,
                candidate: Arc::new(committed.clone()),
                deferred_conversion: true,
            },
        )]);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let mut planned = planned_round(fixture.workspace, Vec::new());
            planned
                .plan
                .local_actions
                .push(hfdrive_core::reconcile::LocalAction {
                    action_id: ActionId::new(),
                    item_id: copy,
                    action: hfdrive_core::reconcile::LocalActionKind::Rename,
                    expected: Some(physical_state.clone()),
                    target: Some(target_state.clone()),
                    local_alias: None,
                });
            stabilize_recovered_action_ids(&context, &mut planned.plan, &committed, &marks)
                .unwrap();
            ids.push(planned.plan.local_actions[0].action_id);
        }
        assert_eq!(ids[0], ids[1]);

        let facts = HashMap::from([(
            ids[0],
            ActionFacts {
                source_path: Some(std::path::PathBuf::from("same.txt")),
                target_path: Some(std::path::PathBuf::from("same (conflict 01234567).txt")),
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
            },
        )]);
        let rename_plan = || {
            let mut planned = planned_round(fixture.workspace, Vec::new());
            planned
                .plan
                .local_actions
                .push(hfdrive_core::reconcile::LocalAction {
                    action_id: ids[0],
                    item_id: copy,
                    action: hfdrive_core::reconcile::LocalActionKind::Rename,
                    expected: Some(physical_state.clone()),
                    target: Some(target_state.clone()),
                    local_alias: None,
                });
            planned
        };
        let first = rename_plan();
        plan::persist_plan_records(&fixture.account, fixture.connection, &first.plan, &facts)
            .await
            .unwrap();
        fixture
            .account
            .set_local_action_state(fixture.connection, ids[0], LocalActionState::Applied)
            .await
            .unwrap();
        std::fs::write(fixture.root.join("same (conflict 01234567).txt"), b"local").unwrap();
        assert!(!fixture.root.join("same.txt").exists());

        // A later conversion failure replans against the same committed
        // destination. The completed row is reused even though its source is
        // now absent; no fresh rename can be dispatched at that source.
        let retry = rename_plan();
        plan::persist_plan_records(&fixture.account, fixture.connection, &retry.plan, &facts)
            .await
            .unwrap();
        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 0,
            }
        );
        let rows = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].action_id, ids[0]);
        assert_eq!(rows[0].state, LocalActionState::Applied);
        assert_eq!(
            std::fs::read(fixture.root.join("same (conflict 01234567).txt")).unwrap(),
            b"local"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn recovered_conflict_copy_rename_executes_with_original_observation_guard() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let original = ItemId::new();
        let copy = ItemId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let physical = item_record(
            copy,
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(version),
            operation,
        );
        let target = ItemRecord {
            name: "same (conflict 01234567).txt".to_owned(),
            ..physical.clone()
        };
        let physical_state = hfdrive_core::reconcile::ItemState::from_record(
            &physical,
            Some(hfdrive_core::storage::Sha256Digest::of(b"local")),
            Some(5),
        )
        .unwrap();
        let target_state = hfdrive_core::reconcile::ItemState::from_record(
            &target,
            Some(hfdrive_core::storage::Sha256Digest::of(b"local")),
            Some(5),
        )
        .unwrap();
        let sources = PlanSources {
            base: Arc::new(
                CatalogView::new(vec![item_state(&root), physical_state.clone()]).unwrap(),
            ),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), target_state.clone()]).unwrap(),
            ),
            intents: Vec::new(),
        };
        let mut planned = planned_round(fixture.workspace, Vec::new());
        planned
            .plan
            .local_actions
            .push(hfdrive_core::reconcile::LocalAction {
                action_id: ActionId::new(),
                item_id: copy,
                action: hfdrive_core::reconcile::LocalActionKind::Rename,
                expected: Some(physical_state),
                target: Some(target_state),
                local_alias: None,
            });
        std::fs::write(fixture.root.join("same.txt"), b"local").unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, original, None)
            .await
            .unwrap();
        let facts = bind_action_facts_for_round(
            &context,
            &planned.plan,
            &sources,
            &HashSet::new(),
            &HashMap::from([(copy, original)]),
        )
        .await
        .unwrap();
        let action = &planned.plan.local_actions[0];
        assert_eq!(
            facts[&action.action_id].expected_generation,
            Some(observation.generation),
            "the new conflict-copy ID must not hide the original generation"
        );

        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 1,
                requeued: 0,
            }
        );
        assert!(!fixture.root.join("same.txt").exists());
        assert_eq!(
            std::fs::read(fixture.root.join("same (conflict 01234567).txt")).unwrap(),
            b"local"
        );
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "a valid original-observation guard never creates replacement work"
        );
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn directory_command_only_move_keeps_child_source_in_physical_namespace() {
        let root = item_record(
            ItemId::new(),
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let directory = item_record(
            ItemId::new(),
            Some(root.item_id),
            "old-directory",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let child = item_record(
            ItemId::new(),
            Some(directory.item_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let child_state = hfdrive_core::reconcile::ItemState::from_record(
            &child,
            Some(hfdrive_core::storage::Sha256Digest::of(b"child")),
            Some(5),
        )
        .unwrap();
        let sources = PlanSources {
            base: Arc::new(
                CatalogView::new(vec![
                    item_state(&root),
                    item_state(&directory),
                    child_state.clone(),
                ])
                .unwrap(),
            ),
            remote: Arc::new(CatalogView::default()),
            intents: vec![hfdrive_core::reconcile::LocalIntent {
                operation_id: directory.item_revision,
                item_id: directory.item_id,
                origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
                observed_generation: 1,
                change: hfdrive_core::reconcile::LocalChange::Move {
                    parent_id: root.item_id,
                    name: "chosen-directory".to_owned(),
                },
            }],
        };
        let command_operation = sources.intents[0].operation_id;
        let locations = source_locations(&sources, &HashSet::from([command_operation]));
        assert_eq!(
            action_path(&locations, &child_state).unwrap(),
            std::path::PathBuf::from("old-directory/child.txt"),
            "a requested directory command must not move the child's live guard"
        );

        let observed_move = hfdrive_core::reconcile::LocalIntent {
            operation_id: OperationId::new(),
            item_id: directory.item_id,
            origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
            observed_generation: 2,
            change: hfdrive_core::reconcile::LocalChange::Move {
                parent_id: root.item_id,
                name: "explorer-directory".to_owned(),
            },
        };
        let with_observed_move = PlanSources {
            base: sources.base.clone(),
            remote: sources.remote.clone(),
            intents: vec![observed_move, sources.intents[0].clone()],
        };
        let locations = source_locations(&with_observed_move, &HashSet::from([command_operation]));
        assert_eq!(
            action_path(&locations, &child_state).unwrap(),
            std::path::PathBuf::from("explorer-directory/child.txt"),
            "only the command operation is excluded; the genuine Explorer move binds the child"
        );
        assert_eq!(
            observed_source_action_path(&locations, &item_state(&directory)).unwrap(),
            std::path::PathBuf::from("explorer-directory"),
            "the directory's own guard also binds at its observed location"
        );
    }

    #[tokio::test]
    async fn directory_choice_original_name_still_reverses_genuine_explorer_move() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let directory = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old",
            ItemKind::Directory,
            None,
            revision,
        );
        let command_operation = OperationId::new();
        let mut command = intent_entry(
            fixture.connection,
            command_operation,
            Some(directory.item_id),
            None,
            None,
            2,
            &SyncIntent::Move {
                item_id: *directory.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "old".to_owned(),
            },
        )
        .unwrap();
        crate::sync::outbox::mark_directory_conflict_resolution(&mut command);
        let genuine_move = hfdrive_core::reconcile::LocalIntent {
            operation_id: OperationId::new(),
            item_id: directory.item_id,
            origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
            observed_generation: 1,
            change: hfdrive_core::reconcile::LocalChange::Move {
                parent_id: fixture.root_item,
                name: "middle".to_owned(),
            },
        };
        let command_intent = hfdrive_core::reconcile::LocalIntent {
            operation_id: command_operation,
            item_id: directory.item_id,
            origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
            observed_generation: 2,
            change: hfdrive_core::reconcile::LocalChange::Move {
                parent_id: fixture.root_item,
                name: "old".to_owned(),
            },
        };
        let sources = PlanSources {
            base: Arc::new(
                CatalogView::new(vec![item_state(&root), item_state(&directory)]).unwrap(),
            ),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), item_state(&directory)]).unwrap(),
            ),
            intents: vec![genuine_move, command_intent],
        };
        let mut planned = planned_round(fixture.workspace, Vec::new());

        plan_enqueue_only_updates(&context, &[command], &sources, &mut planned.plan, false)
            .unwrap();

        assert_eq!(planned.plan.local_actions.len(), 1);
        let rename = &planned.plan.local_actions[0];
        assert_eq!(rename.expected.as_ref().unwrap().name, "middle");
        assert_eq!(rename.target.as_ref().unwrap().name, "old");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_directory_resolution_choice_reopens_and_moves_child() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let directory = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old-directory",
            ItemKind::Directory,
            None,
            revision,
        );
        let child_version = VersionId::new();
        let child_bytes = b"child bytes move with the directory";
        let child = item_record(
            ItemId::new(),
            Some(directory.item_id),
            "child.txt",
            ItemKind::File,
            Some(child_version),
            revision,
        );
        let (mut metadata, _, mut head) = committed_catalog(
            fixture.workspace,
            initial,
            &[root.clone(), directory.clone(), child.clone()],
        )
        .await;
        let child_body = version_content_metadata(fixture.workspace, child_version, child_bytes);
        let child_object = format::from_version_bytes(&child_body).unwrap().object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(child_version) {
                *body = child_body.clone();
            }
        }
        remote.seed_payload(child_object, child_bytes);
        remote.seed(
            "old-directory/child.txt",
            child_bytes,
            Some("2026-12-04T00:00:00Z"),
        );
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("old-directory/child.txt".to_owned())
                .unwrap(),
            binding,
            child.item_id,
            child_version,
            revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, directory.clone(), child.clone()],
        )
        .await
        .unwrap();
        for record in [&directory, &child] {
            let state = if record.kind == ItemKind::Directory {
                item_state(record)
            } else {
                hfdrive_core::reconcile::ItemState::from_record(
                    record,
                    Some(hfdrive_core::storage::Sha256Digest::of(child_bytes)),
                    Some(child_bytes.len() as u64),
                )
                .unwrap()
            };
            fixture
                .account
                .upsert_item(plan::target_registry_item(fixture.connection, &state, &[]))
                .await
                .unwrap();
        }
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::create_dir(fixture.root.join("old-directory")).unwrap();
        std::fs::write(fixture.root.join("old-directory/child.txt"), child_bytes).unwrap();
        let operation = OperationId::new();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, directory.item_id, None)
            .await
            .unwrap();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, directory.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let mut entry = intent_entry(
            fixture.connection,
            operation,
            Some(directory.item_id),
            Some(initial),
            base_json,
            observation.generation,
            &SyncIntent::Move {
                item_id: *directory.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "chosen-directory".to_owned(),
            },
        )
        .unwrap();
        crate::sync::outbox::mark_directory_conflict_resolution(&mut entry);
        fixture.account.record_outbox(entry).await.unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert!(fixture.root.join("old-directory/child.txt").exists());
        assert!(!fixture.root.join("chosen-directory").exists());

        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert_eq!(
            recovered.applied_local_actions, 1,
            "the command's requested location still needs its guarded Explorer rename"
        );
        assert!(!fixture.root.join("old-directory").exists());
        assert_eq!(
            std::fs::read(fixture.root.join("chosen-directory/child.txt")).unwrap(),
            child_bytes
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(directory.item_id).unwrap().name,
            "chosen-directory"
        );
        assert_eq!(
            sealed.get(child.item_id).unwrap().parent_id,
            Some(directory.item_id)
        );

        // The same command origin must also plan the guarded rename on an
        // unambiguous first HEAD response; only recovery gets the overlay path.
        let second_operation = OperationId::new();
        let second_observation = fixture
            .account
            .bump_observation(fixture.connection, directory.item_id, None)
            .await
            .unwrap();
        let second_base = candidates[0].commit.commit_id;
        let second_base_json = fixture
            .account
            .get_common_base(fixture.connection, directory.item_id, second_base)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let mut second = intent_entry(
            fixture.connection,
            second_operation,
            Some(directory.item_id),
            Some(second_base),
            second_base_json,
            second_observation.generation,
            &SyncIntent::Move {
                item_id: *directory.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "final-directory".to_owned(),
            },
        )
        .unwrap();
        crate::sync::outbox::mark_directory_conflict_resolution(&mut second);
        fixture.account.record_outbox(second).await.unwrap();
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        let applied = run_round(&context, true).await.unwrap();
        assert_eq!(applied.applied_local_actions, 1);
        assert!(!fixture.root.join("chosen-directory").exists());
        assert_eq!(
            std::fs::read(fixture.root.join("final-directory/child.txt")).unwrap(),
            child_bytes
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, second_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_directory_only_delete_recovers_existing_child_tombstone() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let directory = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "folder",
            ItemKind::Directory,
            None,
            revision,
        );
        let child_version = VersionId::new();
        let child_bytes = b"already catalogued child";
        let child = item_record(
            ItemId::new(),
            Some(directory.item_id),
            "child.txt",
            ItemKind::File,
            Some(child_version),
            revision,
        );
        let (mut metadata, _, mut head) = committed_catalog(
            fixture.workspace,
            initial,
            &[root.clone(), directory.clone(), child.clone()],
        )
        .await;
        let child_body = version_content_metadata(fixture.workspace, child_version, child_bytes);
        let child_object = format::from_version_bytes(&child_body).unwrap().object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(child_version) {
                *body = child_body.clone();
            }
        }
        remote.seed_payload(child_object, child_bytes);
        remote.seed(
            "folder/child.txt",
            child_bytes,
            Some("2026-12-04T00:00:00Z"),
        );
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("folder/child.txt".to_owned()).unwrap(),
            binding,
            child.item_id,
            child_version,
            revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, directory.clone(), child.clone()],
        )
        .await
        .unwrap();
        for record in [&directory, &child] {
            let state = if record.kind == ItemKind::Directory {
                item_state(record)
            } else {
                hfdrive_core::reconcile::ItemState::from_record(
                    record,
                    Some(hfdrive_core::storage::Sha256Digest::of(child_bytes)),
                    Some(child_bytes.len() as u64),
                )
                .unwrap()
            };
            fixture
                .account
                .upsert_item(plan::target_registry_item(fixture.connection, &state, &[]))
                .await
                .unwrap();
        }
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::create_dir(fixture.root.join("folder")).unwrap();
        std::fs::write(fixture.root.join("folder/child.txt"), child_bytes).unwrap();
        let child_live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("folder/child.txt"),
        )
        .unwrap();
        // The child is already materialized but has no outbox row of its own.
        fixture
            .account
            .bump_observation(
                fixture.connection,
                child.item_id,
                child_live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        std::fs::remove_dir_all(fixture.root.join("folder")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, directory.item_id, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, directory.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let delete_entry = intent_entry(
            fixture.connection,
            delete_operation,
            Some(directory.item_id),
            Some(initial),
            base_json,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *directory.item_id.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete_entry, None)
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();

        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![delete_operation]);
        assert_eq!(recovered.applied_local_actions, 0);
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        for item in [directory.item_id, child.item_id] {
            let tombstone = sealed.get(item).unwrap();
            assert!(tombstone.deleted);
            assert_eq!(tombstone.deletion_operation, Some(delete_operation));
        }
        assert!(!fixture.root.join("folder").exists());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn later_delete_publishes_and_retires_older_uncaptured_edit() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let old_version = VersionId::new();
        let old_bytes = b"old!";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "edit-then-delete.txt",
            ItemKind::File,
            Some(old_version),
            revision,
        );
        let (mut metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let version_body = version_content_metadata(fixture.workspace, old_version, old_bytes);
        let object_key = format::from_version_bytes(&version_body)
            .unwrap()
            .object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(old_version) {
                *body = version_body.clone();
            }
        }
        remote.seed_payload(object_key, old_bytes);
        remote.seed(
            "edit-then-delete.txt",
            old_bytes,
            Some("2026-12-04T00:00:00Z"),
        );
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let ordinary_path =
            hfdrive_core::storage::OrdinaryPath::new("edit-then-delete.txt".to_owned()).unwrap();
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(&ordinary_path, binding, file.item_id, old_version, revision);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let base_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(old_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &base_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(
            fixture.root.join("edit-then-delete.txt"),
            b"uncaptured edit",
        )
        .unwrap();
        let edited_live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("edit-then-delete.txt"),
        )
        .unwrap();
        let edited_observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                edited_live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let edit_operation = OperationId::new();
        let edit_base = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let edit = intent_entry(
            fixture.connection,
            edit_operation,
            Some(file.item_id),
            Some(initial),
            edit_base,
            edited_observation.generation,
            &SyncIntent::Content {
                item_id: *file.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, edit, None)
            .await
            .unwrap();
        std::fs::remove_file(fixture.root.join("edit-then-delete.txt")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        assert!(delete_observation.generation > edited_observation.generation);
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(file.item_id),
            Some(initial),
            None,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *file.item_id.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.committed.len(), 1);
        for operation in [edit_operation, delete_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete
            );
        }
        assert!(
            load_journal(&fixture.account, fixture.connection, edit_operation)
                .await
                .unwrap()
                .capture
                .is_none(),
            "the deleted source was never captured or uploaded"
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        let tombstone = sealed.get(file.item_id).unwrap();
        assert!(tombstone.deleted);
        assert_eq!(tombstone.deletion_operation, Some(delete_operation));
        assert!(!fixture.root.join("edit-then-delete.txt").exists());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn verified_delete_retires_requeued_replace_and_allows_unrelated_upload() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let old_version = VersionId::new();
        let old_bytes = b"old!";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "replacement.txt",
            ItemKind::File,
            Some(old_version),
            revision,
        );
        let (mut metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let old_version_body = version_content_metadata(fixture.workspace, old_version, old_bytes);
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(old_version) {
                *body = old_version_body.clone();
            }
        }
        remote.seed("replacement.txt", old_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("replacement.txt".to_owned()).unwrap(),
            binding,
            file.item_id,
            old_version,
            revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(old_bytes)),
            Some(old_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &old_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        let replacement = OperationId::new();
        let action_id = ActionId::from_uuid(*replacement.as_uuid()).unwrap();
        fixture
            .account
            .record_local_action(LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(file.item_id),
                kind: StateActionKind::DeletePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: Some(old_version),
                new_version: None,
                source_path: Some("replacement.txt".into()),
                target_path: None,
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        std::fs::write(fixture.root.join("replacement.txt"), b"refused replacement").unwrap();
        let live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("replacement.txt"),
        )
        .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let replacement_entry = intent_entry(
            fixture.connection,
            replacement,
            Some(file.item_id),
            Some(initial),
            base_json,
            observation.generation,
            &SyncIntent::Content {
                item_id: *file.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, replacement_entry, None)
            .await
            .unwrap();
        std::fs::remove_file(fixture.root.join("replacement.txt")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(file.item_id),
            Some(initial),
            None,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *file.item_id.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();
        let (published, published_operation, published_version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "unrelated-ready.txt",
            b"unrelated ready bytes",
        )
        .await;
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("unrelated-ready.txt"),
                        apply::file_identity(fixture.workspace, published, published_version),
                    ))
                    .is_none()
            );
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.committed.len(), 1);
        for operation in [replacement, delete_operation, published_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete
            );
        }
        assert_eq!(
            remote.bytes_of("unrelated-ready.txt").unwrap().as_ref(),
            b"unrelated ready bytes"
        );
        assert!(
            load_journal(&fixture.account, fixture.connection, replacement)
                .await
                .unwrap()
                .capture
                .is_none()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn never_published_create_delete_closes_with_unrelated_upload() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        let removed = ItemId::new();
        let removed_operation = OperationId::new();
        std::fs::write(
            fixture.root.join("removed-before-capture.txt"),
            b"temporary",
        )
        .unwrap();
        let removed_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: removed,
            parent_id: Some(fixture.root_item),
            name: "removed-before-capture.txt".to_owned(),
            name_key: "removed-before-capture.txt".to_owned(),
            kind: hfdrive_state::ItemKind::File,
            revision: removed_operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": 9 }),
        };
        let create = intent_entry(
            fixture.connection,
            removed_operation,
            Some(removed),
            Some(initial),
            None,
            1,
            &SyncIntent::Create {
                item_id: *removed.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "removed-before-capture.txt".to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(Some(removed_row), create, None)
            .await
            .unwrap();
        std::fs::remove_file(fixture.root.join("removed-before-capture.txt")).unwrap();
        let delete_observation = fixture
            .account
            .bump_observation(fixture.connection, removed, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(removed),
            Some(initial),
            None,
            delete_observation.generation,
            &SyncIntent::Delete {
                item_id: *removed.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();
        let (published, published_operation, published_version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "independent.txt",
            b"independent upload",
        )
        .await;
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("independent.txt"),
                        apply::file_identity(fixture.workspace, published, published_version),
                    ))
                    .is_none()
            );
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.committed.len(), 1);
        for operation in [removed_operation, delete_operation, published_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete
            );
        }
        assert_eq!(
            remote.bytes_of("independent.txt").unwrap().as_ref(),
            b"independent upload"
        );
        assert!(remote.bytes_of("removed-before-capture.txt").is_none());
        assert!(
            load_journal(&fixture.account, fixture.connection, removed_operation)
                .await
                .unwrap()
                .capture
                .is_none(),
            "the nonexistent source is never retried"
        );
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert!(sealed.get(removed).is_none());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn capture_journal_then_local_delete_reopen_recovers_ready_snapshot() {
        let mut fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let upload = UploadId::new();
        let bytes = b"staged before deletion";
        std::fs::write(fixture.root.join("staged.txt"), bytes).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            Some(initial),
            None,
            1,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "staged.txt".to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        let item_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: item,
            parent_id: Some(fixture.root_item),
            name: "staged.txt".to_owned(),
            name_key: "staged.txt".to_owned(),
            kind: hfdrive_state::ItemKind::File,
            revision: operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": bytes.len() }),
        };
        fixture
            .account
            .record_observed_work(Some(item_row), entry, None)
            .await
            .unwrap();
        let snapshot = SnapshotId::new();
        let request = crate::sync::capture::CaptureRequest {
            connection_id: fixture.connection,
            source: fixture.root.join("staged.txt"),
            staging_dir: fixture.directory.path().to_path_buf(),
            item_id: item,
            operation_id: operation,
            snapshot_id: snapshot,
            upload_id: upload,
            expected: None,
            workspace: fixture.workspace,
        };
        let captured = crate::sync::capture::capture_local_change(
            &fixture.account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        .unwrap();
        save_journal(
            &fixture.account,
            fixture.connection,
            operation,
            &PayloadCheckpoints {
                capture: Some(captured.evidence),
                ..Default::default()
            },
            TransferState::InProgress,
        )
        .await
        .unwrap();
        // Stop in the exact crash window after the capture journal and Ready
        // row, but before Observed -> SnapshotReady binds snapshot_id.
        let interrupted = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(interrupted.state, OutboxState::Observed);
        assert_eq!(interrupted.snapshot_id, None);
        let ready = fixture
            .account
            .snapshot(fixture.connection, snapshot)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.status, hfdrive_state::SnapshotStatus::Ready);
        assert_eq!(ready.operation_id, Some(operation));
        assert!(
            load_journal(&fixture.account, fixture.connection, operation)
                .await
                .unwrap()
                .capture
                .is_some()
        );

        std::fs::remove_file(fixture.root.join("staged.txt")).unwrap();
        let deleted = fixture
            .account
            .bump_observation(fixture.connection, item, None)
            .await
            .unwrap();
        let delete_operation = OperationId::new();
        let delete = intent_entry(
            fixture.connection,
            delete_operation,
            Some(item),
            Some(initial),
            None,
            deleted.generation,
            &SyncIntent::Delete {
                item_id: *item.as_uuid(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, delete, None)
            .await
            .unwrap();

        drop(context);
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        run_round(&context, true).await.unwrap();
        let active = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert!(!plan::superseded_uncaptured(&active).contains(&operation));
        let staged = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(staged.state, OutboxState::SnapshotReady);
        upload_entry(&context, &staged).await.unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PayloadReady
        );

        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.committed.len(), 1);
        for operation in [operation, delete_operation] {
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Complete
            );
        }
        assert!(remote.bytes_of("staged.txt").is_none());
        assert!(!fixture.root.join("staged.txt").exists());
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        let tombstone = sealed.get(item).unwrap();
        assert!(tombstone.deleted);
        assert_eq!(
            tombstone.content_version_id,
            Some(version),
            "the deletion retains the captured version in history"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn flushed_capture_before_ready_resumes_same_snapshot_under_one_file_budget() {
        let mut fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, head) = committed_catalog(fixture.workspace, initial, &[root]).await;
        remote.serve_catalog(head, metadata);
        let bytes = b"flushed original bytes";
        let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: bytes.len() as u64,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let item = ItemId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let upload = UploadId::new();
        let snapshot = SnapshotId::new();
        std::fs::write(fixture.root.join("flushed.txt"), bytes).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            1,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "flushed.txt".to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        let item_row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: item,
            parent_id: Some(fixture.root_item),
            name: "flushed.txt".to_owned(),
            name_key: "flushed.txt".to_owned(),
            kind: hfdrive_state::ItemKind::File,
            revision: operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": bytes.len() }),
        };
        fixture
            .account
            .record_observed_work(Some(item_row), entry, None)
            .await
            .unwrap();
        let request = crate::sync::capture::CaptureRequest {
            connection_id: fixture.connection,
            source: fixture.root.join("flushed.txt"),
            staging_dir: fixture.directory.path().to_path_buf(),
            item_id: item,
            operation_id: operation,
            snapshot_id: snapshot,
            upload_id: upload,
            expected: None,
            workspace: fixture.workspace,
        };
        crate::sync::capture::seams::install_after_capture_evidence(Box::new(|| {
            Err(crate::sync::capture::CaptureFailure::Cancelled)
        }));
        assert!(matches!(
            crate::sync::capture::capture_local_change_journaled(
                &fixture.account,
                &scheduler,
                *fixture.workspace.as_uuid(),
                &request,
                &cancel,
            )
            .await,
            Err(crate::sync::capture::CaptureFailure::Cancelled)
        ));
        let (_, bound, _, _) =
            load_journal_with_capture(&fixture.account, fixture.connection, operation)
                .await
                .unwrap();
        assert_eq!(bound, Some(snapshot));
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, snapshot)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Capturing
        );

        // A reopen must use the flushed registration, not the now-changed
        // source. A second snapshot cannot fit the one-file admission budget.
        std::fs::write(
            fixture.root.join("flushed.txt"),
            b"changed live bytes that must not be recaptured",
        )
        .unwrap();
        let account_key = fixture.account.account_key();
        fixture.state.close().await.unwrap();
        fixture.state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        fixture.account = fixture.state.open_account(account_key).await.unwrap();
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let interrupted = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let mut recovered = vec![interrupted];
        recover_ready_captures(&context, &mut recovered)
            .await
            .unwrap();
        assert_eq!(recovered[0].snapshot_id, Some(snapshot));
        let ready = fixture
            .account
            .snapshot(fixture.connection, snapshot)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ready.status, hfdrive_state::SnapshotStatus::Ready);
        assert_eq!(ready.size, Some(bytes.len() as u64));
        assert_eq!(
            ready.sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(bytes))
        );

        upload_entry(&context, &recovered[0]).await.unwrap();
        let uploaded = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.state, OutboxState::PayloadReady);
        assert_eq!(
            uploaded.object_ref.unwrap().sha256,
            hfdrive_core::storage::Sha256Digest::of(bytes)
        );
        assert_eq!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .len(),
            1,
            "recovery never allocates a replacement snapshot"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn repeated_failed_captures_do_not_block_unrelated_ready_upload() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, head) =
            committed_catalog(fixture.workspace, CommitId::new(), &[root]).await;
        remote.serve_catalog(head, metadata);
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let mut entries = Vec::new();
        for (name, bytes) in [
            ("busy.txt", b"busy bytes".as_slice()),
            ("ready.txt", b"ready bytes".as_slice()),
        ] {
            let item = ItemId::new();
            let operation = OperationId::new();
            std::fs::write(fixture.root.join(name), bytes).unwrap();
            let entry = intent_entry(
                fixture.connection,
                operation,
                Some(item),
                None,
                None,
                1,
                &SyncIntent::Create {
                    item_id: *item.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                    kind: IntentKind::File,
                    content: Some(PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at: "2026-12-04T00:00:00Z".to_owned(),
                    }),
                },
            )
            .unwrap();
            let row = hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: item,
                parent_id: Some(fixture.root_item),
                name: name.to_owned(),
                name_key: name.to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: operation,
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({ "size": bytes.len() }),
            };
            fixture
                .account
                .record_observed_work(Some(row), entry, None)
                .await
                .unwrap();
            entries.push(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        let writer = std::fs::OpenOptions::new()
            .write(true)
            .open(fixture.root.join("busy.txt"))
            .unwrap();
        for _ in 0..2 {
            assert!(upload_entry(&context, &entries[0]).await.is_err());
        }
        let mut recovered = entries.clone();
        recover_ready_captures(&context, &mut recovered)
            .await
            .unwrap();

        upload_entry(&context, &recovered[1]).await.unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, recovered[1].operation_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PayloadReady,
            "an unrelated ready upload proceeds while the writer is held"
        );
        drop(writer);
        upload_entry(&context, &recovered[0]).await.unwrap();
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(
            snapshots
                .iter()
                .filter(|row| row.operation_id == Some(recovered[0].operation_id))
                .count(),
            1,
            "the released writer reuses one unproven registration"
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, recovered[0].operation_id)
                .await
                .unwrap()
                .unwrap()
                .object_ref
                .unwrap()
                .sha256,
            hfdrive_core::storage::Sha256Digest::of(b"busy bytes")
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn resumed_staging_must_match_the_digest_journaled_before_the_stop() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let operation = OperationId::new();
        let snapshot = SnapshotId::new();
        let original = b"original staged bytes";
        let damaged = b"damaged staged bytes!";
        assert_eq!(original.len(), damaged.len());
        std::fs::write(fixture.root.join("source.txt"), original).unwrap();
        let live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("source.txt"))
                .unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            1,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "source.txt".to_owned(),
                kind: IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        let row = hfdrive_state::ItemRecord {
            connection_id: fixture.connection,
            item_id: item,
            parent_id: Some(fixture.root_item),
            name: "source.txt".to_owned(),
            name_key: "source.txt".to_owned(),
            kind: hfdrive_state::ItemKind::File,
            revision: operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": original.len() }),
        };
        fixture
            .account
            .record_observed_work(Some(row), entry, None)
            .await
            .unwrap();
        let staged = fixture.directory.path().join("staged.bin");
        std::fs::write(&staged, original).unwrap();
        fixture
            .account
            .begin_snapshot(fixture.connection, snapshot, staged.clone())
            .await
            .unwrap();
        fixture
            .account
            .bind_snapshot_operation(fixture.connection, snapshot, operation)
            .await
            .unwrap();
        save_capture_journal(
            &fixture.account,
            fixture.connection,
            operation,
            snapshot,
            hfdrive_core::storage::Sha256Digest::of(original),
            &PayloadCheckpoints {
                capture: Some(CaptureEvidence {
                    volume_serial_number: live.identity.volume_serial_number,
                    file_id: live.identity.file_id,
                    size: live.size,
                    last_write_time_100ns: live.last_write_time_100ns,
                    usn: live.usn,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        std::fs::write(&staged, damaged).unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let mut entries = vec![entry];

        recover_ready_captures(&context, &mut entries)
            .await
            .unwrap();

        assert_eq!(entries[0].snapshot_id, None);
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, snapshot)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Capturing,
            "same-size damage is never promoted with a newly computed digest"
        );
        assert!(upload_entry(&context, &entries[0]).await.is_err());
        assert_eq!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .len(),
            1,
            "the evidence-bearing registration is not recaptured over"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_ambiguous_create_recovers_original_capture_without_conflict_copy() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let bytes = b"landed create";
        let (item, operation, version) =
            stage_new_file(&fixture, &context, initial, "landed.txt", bytes).await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PublishUnknown
        );
        assert_eq!(remote.published_candidates().len(), 1);

        // Recovery must convert the exact original capture, before the
        // committed addition can be mistaken for a remote-only create against
        // a foreign plain occupant.
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("landed.txt"),
                        apply::file_identity(fixture.workspace, item, version),
                    ))
                    .is_none()
            );
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert_eq!(
            std::fs::read(fixture.root.join("landed.txt")).unwrap(),
            bytes
        );
        assert_eq!(remote.bytes_of("landed.txt").unwrap().as_ref(), bytes);
        assert_eq!(
            remote.published_candidates().len(),
            1,
            "identity recovery performs no second HEAD write"
        );
        assert!(
            fixture
                .account
                .list_conflicts(fixture.connection)
                .await
                .unwrap()
                .is_empty(),
            "the captured file is not a collision or conflict copy"
        );
        assert!(
            fixture
                .account
                .list_local_actions(fixture.connection, None)
                .await
                .unwrap()
                .is_empty(),
            "no remote-only placeholder create is journaled"
        );
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(entry.state, OutboxState::LocalApplyPending);
        apply::complete_publication(&fixture.account, fixture.connection, operation)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        let items = fixture
            .account
            .list_all_items(fixture.connection, true)
            .await
            .unwrap();
        assert_eq!(
            items.iter().filter(|item| item.parent_id.is_some()).count(),
            1
        );
        let registry = fixture
            .account
            .item(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry.name, "landed.txt");
        assert_eq!(registry.content_version_id, Some(version));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_create_reopen_binds_latest_equal_byte_descendant_version() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let bytes = b"same B bytes";
        let (item, operation, _) =
            stage_new_file(&fixture, &context, initial, "equal.txt", bytes).await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        let latest = VersionId::new();
        publish_descendant_content(&context, &remote, item, latest, bytes).await;
        for transition in [
            OutboxTransition::Published,
            OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, operation, transition)
                .await
                .unwrap();
        }
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("equal.txt"),
                        apply::file_identity(fixture.workspace, item, latest),
                    ))
                    .is_none()
            );
        });

        run_round(&context, true).await.unwrap();

        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, item)
                .await
                .unwrap()
                .unwrap()
                .content_version_id,
            Some(latest),
            "the non-relocated create adopts the latest equal-byte inline version"
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_conflict_renamed_first_create_preserves_both_files_and_bytes() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let peer_commit = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let peer_version = VersionId::new();
        let peer_bytes = b"peer bytes at the original name";
        let peer = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(peer_version),
            peer_revision,
        );
        let (mut metadata, _catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), peer.clone()],
        )
        .await;
        let peer_body = version_content_metadata(fixture.workspace, peer_version, peer_bytes);
        let peer_object = format::from_version_bytes(&peer_body).unwrap().object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(peer_version) {
                *body = peer_body.clone();
            }
        }
        remote.seed_payload(peer_object, peer_bytes);
        remote.seed("same.txt", peer_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("same.txt".to_owned()).unwrap(),
            binding,
            peer.item_id,
            peer_version,
            peer_revision,
        );
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let local_bytes = b"local first-create bytes";
        let (item, operation, version) =
            stage_new_file(&fixture, &context, initial, "same.txt", local_bytes).await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(remote.published_candidates().len(), 1);
        let candidate_id = remote.published_candidates()[0].commit.commit_id;
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let candidate = committed_candidate_view(&context, &parked, candidate_id)
            .await
            .unwrap();
        let conflict_name = candidate.get(item).unwrap().name.clone();
        assert_ne!(conflict_name, "same.txt");
        assert_eq!(candidate.get(peer.item_id).unwrap().name, "same.txt");
        assert_eq!(
            std::fs::read(fixture.root.join("same.txt")).unwrap(),
            local_bytes
        );

        // The first-time create has no old common-base row. Recovery uses its
        // observed parent/name, moves it to the committed conflict name, then
        // materializes the peer at the vacated original path.
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join(&conflict_name),
                        apply::file_identity(fixture.workspace, item, version),
                    ))
                    .is_none()
            );
        });
        CREATE_TARGET.with(|expectation| {
            assert!(expectation.borrow().is_empty());
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: peer_bytes.len() as u64,
                directory: false,
                identity: Some(apply::file_identity(
                    fixture.workspace,
                    peer.item_id,
                    peer_version,
                )),
            });
        });
        CREATED_PLACEHOLDERS.with(|created| assert!(created.borrow().is_empty()));
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert_eq!(recovered.applied_local_actions, 2);
        assert_eq!(
            std::fs::read(fixture.root.join(&conflict_name)).unwrap(),
            local_bytes
        );
        assert!(fixture.root.join("same.txt").exists());
        assert_eq!(remote.bytes_of("same.txt").unwrap().as_ref(), peer_bytes);
        assert_eq!(
            remote.bytes_of(&conflict_name).unwrap().as_ref(),
            local_bytes
        );
        let created =
            CREATED_PLACEHOLDERS.with(|created| std::mem::take(&mut *created.borrow_mut()));
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].0.as_str(), "same.txt");
        assert_eq!(
            created[0].1,
            apply::file_identity(fixture.workspace, peer.item_id, peer_version)
        );
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        assert!(CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()));
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(item).unwrap().content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(local_bytes))
        );
        assert_eq!(
            sealed.get(peer.item_id).unwrap().content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(peer_bytes))
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_conflict_renamed_existing_move_preserves_both_files_and_bytes() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let peer_commit = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let local_version = VersionId::new();
        let local_bytes = b"existing local bytes at observed move";
        let local = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old.txt",
            ItemKind::File,
            Some(local_version),
            base_revision,
        );
        let peer_version = VersionId::new();
        let peer_bytes = b"peer bytes at contested move target";
        let peer = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(peer_version),
            peer_revision,
        );
        let (mut metadata, _catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), local.clone(), peer.clone()],
        )
        .await;
        for (version, bytes) in [
            (local_version, local_bytes.as_slice()),
            (peer_version, peer_bytes.as_slice()),
        ] {
            let body = version_content_metadata(fixture.workspace, version, bytes);
            let object = format::from_version_bytes(&body).unwrap().object_key;
            let mut found = false;
            for (record, metadata_body) in &mut metadata {
                if *record == MetadataRecord::Version(version) {
                    *metadata_body = body.clone();
                    found = true;
                }
            }
            if !found {
                metadata.push((MetadataRecord::Version(version), body));
            }
            remote.seed_payload(object, bytes);
        }
        remote.seed("same.txt", peer_bytes, Some("2026-12-04T00:00:00Z"));
        remote.seed("old.txt", local_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        for (path, item, version, revision) in [
            ("old.txt", local.item_id, local_version, base_revision),
            ("same.txt", peer.item_id, peer_version, peer_revision),
        ] {
            remote.seed_present_agreement(
                &hfdrive_core::storage::OrdinaryPath::new(path.to_owned()).unwrap(),
                binding.clone(),
                item,
                version,
                revision,
            );
        }
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, local.clone()],
        )
        .await
        .unwrap();
        let local_state = hfdrive_core::reconcile::ItemState::from_record(
            &local,
            Some(hfdrive_core::storage::Sha256Digest::of(local_bytes)),
            Some(local_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &local_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("old.txt"), local_bytes).unwrap();
        std::fs::rename(fixture.root.join("old.txt"), fixture.root.join("same.txt")).unwrap();
        let moved =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("same.txt"))
                .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                local.item_id,
                moved.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let operation = OperationId::new();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, local.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(local.item_id),
            Some(initial),
            base_json,
            observation.generation,
            &SyncIntent::Move {
                item_id: *local.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "same.txt".to_owned(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        let candidate_id = remote.published_candidates()[0].commit.commit_id;
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let candidate = committed_candidate_view(&context, &parked, candidate_id)
            .await
            .unwrap();
        let conflict_name = candidate.get(local.item_id).unwrap().name.clone();
        assert_ne!(conflict_name, "same.txt");
        assert_eq!(
            std::fs::read(fixture.root.join("same.txt")).unwrap(),
            local_bytes
        );

        CREATE_TARGET.with(|expectation| {
            assert!(expectation.borrow().is_empty());
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: peer_bytes.len() as u64,
                directory: false,
                identity: Some(apply::file_identity(
                    fixture.workspace,
                    peer.item_id,
                    peer_version,
                )),
            });
        });
        CREATED_PLACEHOLDERS.with(|created| assert!(created.borrow().is_empty()));
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert_eq!(recovered.applied_local_actions, 2);
        assert_eq!(
            std::fs::read(fixture.root.join(&conflict_name)).unwrap(),
            local_bytes
        );
        assert!(fixture.root.join("same.txt").exists());
        assert!(!fixture.root.join("old.txt").exists());
        assert_eq!(remote.bytes_of("same.txt").unwrap().as_ref(), peer_bytes);
        assert_eq!(
            remote.bytes_of(&conflict_name).unwrap().as_ref(),
            local_bytes
        );
        let created =
            CREATED_PLACEHOLDERS.with(|created| std::mem::take(&mut *created.borrow_mut()));
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].0, "same.txt");
        assert_eq!(
            created[0].1,
            apply::file_identity(fixture.workspace, peer.item_id, peer_version)
        );
        assert!(CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()));
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(local.item_id).unwrap().content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(local_bytes))
        );
        assert_eq!(
            sealed.get(peer.item_id).unwrap().content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(peer_bytes))
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn completed_create_and_interrupted_equal_byte_edit_keep_dispatched_membership() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let bytes = b"same bytes";
        let (item, create_operation, create_version) =
            stage_new_file(&fixture, &context, initial, "equal.txt", bytes).await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        let candidate_id = remote.published_candidates()[0].commit.commit_id;
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("equal.txt"),
                        apply::file_identity(fixture.workspace, item, create_version),
                    ))
                    .is_none()
            );
        });
        run_round(&context, true).await.unwrap();
        apply::complete_publication(&fixture.account, fixture.connection, create_operation)
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, create_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );

        // A later equal-byte edit has a distinct unpublished version. Adopt
        // the existing HEAD as bookkeeping evidence, then stop before its
        // Published edge. It was never a member of the dispatched candidate.
        let (edit_operation, edit_version) =
            stage_content_edit(&fixture, &context, item, candidate_id, "equal.txt", bytes).await;
        assert_ne!(edit_version, create_version);
        let create = fixture
            .account
            .outbox_entry(fixture.connection, create_operation)
            .await
            .unwrap()
            .unwrap();
        fixture
            .account
            .transition_outbox(
                fixture.connection,
                edit_operation,
                OutboxTransition::MetadataReady {
                    candidate_commit: candidate_id,
                    candidate_head_json: create.candidate_head_json.clone().unwrap(),
                    expected_etag: create.expected_etag.clone().unwrap(),
                },
            )
            .await
            .unwrap();

        run_round(&context, true).await.unwrap();
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, edit_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "bookkeeping adoption cannot select its unpublished capture"
        );
        assert_eq!(remote.published_candidates().len(), 1);
        assert_eq!(
            std::fs::read(fixture.root.join("equal.txt")).unwrap(),
            bytes
        );
        assert_eq!(remote.bytes_of("equal.txt").unwrap().as_ref(), bytes);
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(item).unwrap().content_version_id,
            Some(create_version),
            "recovery accepts the valid dispatched HEAD version"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn lost_candidate_is_recovered_beyond_descendant_rename_and_search_batch() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone()]).await;
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(&fixture.account, fixture.connection, initial, &[root])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (item, operation, version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "before-rename.txt",
            b"candidate",
        )
        .await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parked.state, OutboxState::PublishUnknown);
        let candidate = remote.published_candidates().remove(0);
        let candidate_id = candidate.commit.commit_id;

        // A later rename adopts the original operation ID. Operation-based
        // recovery would incorrectly settle against this descendant instead
        // of continuing to the exact candidate commit.
        let rename_revision = OperationId::new();
        let mut renamed = item_record(
            item,
            Some(fixture.root_item),
            "after-rename.txt",
            ItemKind::File,
            Some(version),
            rename_revision,
        );
        renamed.content_operation = operation;
        renamed.location_operation = operation;
        let rename = hfdrive_core::reconcile::RemoteOp {
            record: renamed,
            change: format::ChangeKind::Location,
            old_revision: Some(operation),
        };
        let changes = [format::ItemChange {
            item_id: item,
            change: format::ChangeKind::Location,
            old_revision: Some(operation),
            new_revision: rename_revision,
        }];
        let empty_plan = planned_round(fixture.workspace, Vec::new()).plan;
        let candidate_head = RemoteHead {
            head: candidate.head.clone(),
            etag: None,
        };
        let (descendant, _bundle) =
            build_candidate(&context, &candidate_head, &[rename], &changes, &empty_plan)
                .await
                .unwrap();
        remote.land_candidate(&descendant);
        let descendant_id = descendant.commit.commit_id;

        // Cross one complete fetch batch as well. The retained cursor must
        // continue at the next unread parent rather than restart at HEAD.
        let mut current = RemoteHead {
            head: descendant.head.clone(),
            etag: None,
        };
        for _ in 0..(ANCESTRY_SEARCH_BATCH - 1) {
            let (empty, _bundle) = build_candidate(&context, &current, &[], &[], &empty_plan)
                .await
                .unwrap();
            remote.land_candidate(&empty);
            current = RemoteHead {
                head: empty.head.clone(),
                etag: None,
            };
        }

        let resolved = classify_parked(&context, &parked).await.unwrap();
        assert_eq!(resolved, Some(candidate_id));
        assert_ne!(resolved, Some(descendant_id));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn parked_entries_share_one_candidate_ancestry_walk() {
        let fixture = connection_fixture().await;
        let candidate_id = CommitId::new();
        let descendant_id = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (candidate_records, _root, candidate_head) =
            committed_catalog(fixture.workspace, candidate_id, &[root.clone()]).await;
        let candidate_commit = candidate_records
            .iter()
            .find(|(record, _)| *record == MetadataRecord::Commit(candidate_id))
            .map(|(_, body)| format::from_commit_bytes(body).unwrap())
            .unwrap();
        let bundle = CandidateBundle {
            head: to_json(&candidate_head.head).unwrap(),
            commit: to_json(&candidate_commit).unwrap(),
            versions: Vec::new(),
        };
        let bundle_json = to_json(&bundle).unwrap();
        let (mut descendant_records, _root, descendant_head) =
            committed_catalog(fixture.workspace, descendant_id, &[root]).await;
        for (record, body) in &mut descendant_records {
            if *record == MetadataRecord::Commit(descendant_id) {
                let mut commit = format::from_commit_bytes(body).unwrap();
                commit.parent_commit_id = Some(candidate_id);
                *body = format::to_commit_bytes(&commit).unwrap().into();
            }
        }
        let remote = HeadOnlyRemote {
            head: Some(descendant_head),
            records: candidate_records
                .into_iter()
                .chain(descendant_records)
                .collect(),
            ..Default::default()
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        for name in ["one.txt", "two.txt"] {
            let item = ItemId::new();
            let operation = OperationId::new();
            let entry = intent_entry(
                fixture.connection,
                operation,
                Some(item),
                None,
                None,
                0,
                &SyncIntent::Move {
                    item_id: *item.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                },
            )
            .unwrap();
            fixture.account.record_outbox(entry).await.unwrap();
            for transition in [
                OutboxTransition::MetadataReady {
                    candidate_commit: candidate_id,
                    candidate_head_json: bundle_json.clone(),
                    expected_etag: "\"fixture\"".to_owned(),
                },
                OutboxTransition::PublishUnknown {
                    retry_class: RetryClass::None,
                    next_attempt_at_ms: None,
                },
            ] {
                fixture
                    .account
                    .transition_outbox(fixture.connection, operation, transition)
                    .await
                    .unwrap();
            }
        }
        let outcome = run_round(&context, false).await.unwrap();
        assert_eq!(outcome.published_operations.len(), 2);
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(descendant_id)),
            2,
            "one shared ancestry walk plus the round's own HEAD commit verification"
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(candidate_id)),
            1,
            "the shared candidate is found by one ancestry walk, not one per entry"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn applied_descendant_skips_pending_candidate_replay() {
        let fixture = connection_fixture().await;
        let initial = CommitId::new();
        let candidate_id = CommitId::new();
        let descendant_id = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (candidate_records, _root, candidate_head) =
            committed_catalog(fixture.workspace, candidate_id, &[root.clone()]).await;
        let mut candidate_commit = candidate_records
            .iter()
            .find(|(record, _)| *record == MetadataRecord::Commit(candidate_id))
            .map(|(_, body)| format::from_commit_bytes(body).unwrap())
            .unwrap();
        candidate_commit.parent_commit_id = Some(initial);
        let bundle_json = to_json(&CandidateBundle {
            head: to_json(&candidate_head.head).unwrap(),
            commit: to_json(&candidate_commit).unwrap(),
            versions: Vec::new(),
        })
        .unwrap();
        let (mut descendant_records, _root, descendant_head) =
            committed_catalog(fixture.workspace, descendant_id, &[root]).await;
        for (record, body) in &mut descendant_records {
            if *record == MetadataRecord::Commit(descendant_id) {
                let mut commit = format::from_commit_bytes(body).unwrap();
                commit.parent_commit_id = Some(candidate_id);
                *body = format::to_commit_bytes(&commit).unwrap().into();
            }
        }
        let remote = HeadOnlyRemote {
            head: Some(descendant_head),
            records: descendant_records
                .into_iter()
                .chain(candidate_records)
                .collect(),
            ..Default::default()
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let operation = OperationId::new();
        let item = ItemId::new();
        let mut entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            Some(initial),
            None,
            1,
            &SyncIntent::Move {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "old-move.txt".to_owned(),
            },
        )
        .unwrap();
        entry.state = OutboxState::LocalApplyPending;
        entry.candidate_commit = Some(candidate_id);
        entry.candidate_head_json = Some(bundle_json);
        let baseline = hfdrive_state::PublicationBaseline {
            observed_commit: Some(descendant_id),
            published_commit: Some(candidate_id),
            applied_commit: Some(descendant_id),
        };

        let mut verdicts = AncestryVerdicts::new();
        assert!(
            !candidate_recovery_pending(&context, &baseline, &entry, &mut verdicts)
                .await
                .unwrap(),
            "the stale published cursor cannot replay a candidate already sealed through its descendant"
        );
        let reads = remote.metadata_reads.lock().unwrap().len();
        let mut second = entry;
        second.operation_id = OperationId::new();
        assert!(
            !candidate_recovery_pending(&context, &baseline, &second, &mut verdicts)
                .await
                .unwrap()
        );
        assert_eq!(
            remote.metadata_reads.lock().unwrap().len(),
            reads,
            "rows of one candidate share the same applied-head ancestry proof"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn absent_candidate_ancestry_stops_at_its_known_parent() {
        let fixture = connection_fixture().await;
        let candidate_id = CommitId::new();
        let descendant_id = CommitId::new();
        let parent_id = CommitId::new();
        let older_id = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (candidate_records, _root, candidate_head) =
            committed_catalog(fixture.workspace, candidate_id, &[root.clone()]).await;
        let mut candidate_commit = candidate_records
            .iter()
            .find(|(record, _)| *record == MetadataRecord::Commit(candidate_id))
            .map(|(_, body)| format::from_commit_bytes(body).unwrap())
            .unwrap();
        candidate_commit.parent_commit_id = Some(parent_id);
        let bundle_json = to_json(&CandidateBundle {
            head: to_json(&candidate_head.head).unwrap(),
            commit: to_json(&candidate_commit).unwrap(),
            versions: Vec::new(),
        })
        .unwrap();
        let (mut descendant_records, _root, descendant_head) =
            committed_catalog(fixture.workspace, descendant_id, &[root.clone()]).await;
        let (mut parent_records, _root, _parent_head) =
            committed_catalog(fixture.workspace, parent_id, &[root.clone()]).await;
        let (older_records, _root, _older_head) =
            committed_catalog(fixture.workspace, older_id, &[root]).await;
        for (records, commit, parent) in [
            (&mut descendant_records, descendant_id, Some(parent_id)),
            (&mut parent_records, parent_id, Some(older_id)),
        ] {
            for (record, body) in records {
                if *record == MetadataRecord::Commit(commit) {
                    let mut body_commit = format::from_commit_bytes(body).unwrap();
                    body_commit.parent_commit_id = parent;
                    *body = format::to_commit_bytes(&body_commit).unwrap().into();
                }
            }
        }
        let remote = HeadOnlyRemote {
            head: Some(descendant_head),
            records: descendant_records
                .into_iter()
                .chain(parent_records)
                .chain(older_records)
                .collect(),
            ..Default::default()
        };
        let item = ItemId::new();
        let operation = OperationId::new();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            0,
            &SyncIntent::Move {
                item_id: *item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "absent.txt".to_owned(),
            },
        )
        .unwrap();
        fixture.account.record_outbox(entry).await.unwrap();
        for transition in [
            OutboxTransition::MetadataReady {
                candidate_commit: candidate_id,
                candidate_head_json: bundle_json,
                expected_etag: "\"fixture\"".to_owned(),
            },
            OutboxTransition::PublishUnknown {
                retry_class: RetryClass::None,
                next_attempt_at_ms: None,
            },
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, operation, transition)
                .await
                .unwrap();
        }
        let parked = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert_eq!(classify_parked(&context, &parked).await.unwrap(), None);
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(descendant_id)),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(parent_id)),
            1
        );
        assert_eq!(
            remote.metadata_read_count(MetadataRecord::Commit(older_id)),
            0,
            "the known parent terminates the absent-candidate walk"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn candidate_ancestry_rejects_a_cycle_without_retaining_history() {
        let fixture = connection_fixture().await;
        let first = CommitId::new();
        let second = CommitId::new();
        let candidate = CommitId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (mut first_records, _, _) =
            committed_catalog(fixture.workspace, first, &[root.clone()]).await;
        let (mut second_records, _, _) =
            committed_catalog(fixture.workspace, second, &[root]).await;
        for (records, commit, parent) in [
            (&mut first_records, first, second),
            (&mut second_records, second, first),
        ] {
            for (record, body) in records {
                if *record == MetadataRecord::Commit(commit) {
                    let mut commit_body = format::from_commit_bytes(body).unwrap();
                    commit_body.parent_commit_id = Some(parent);
                    *body = format::to_commit_bytes(&commit_body).unwrap().into();
                }
            }
        }
        let remote = HeadOnlyRemote {
            records: first_records.into_iter().chain(second_records).collect(),
            ..Default::default()
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        assert!(matches!(
            exact_candidate_in_ancestry(&context, first, candidate, None).await,
            Err(PublishError::UnsupportedFormat)
        ));
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn restore_only_staging_release_includes_resolve() {
        let connection = ConnectionId::new();
        let workspace = WorkspaceId::new();
        let parent = ItemId::new();
        let restored_version = VersionId::new();
        let body = version_content_metadata(workspace, restored_version, b"historical");
        let record = format::from_version_bytes(&body).unwrap();
        let object = ObjectRef {
            key: record.object_key,
            sha256: record.sha256,
            size: record.size,
            xet_file_id: record.xet_file_id.clone().unwrap(),
        };
        let restored_item = ItemId::new();
        let resolved_item = ItemId::new();
        let restore = intent_entry(
            connection,
            OperationId::new(),
            Some(restored_item),
            None,
            None,
            1,
            &SyncIntent::Restore {
                item_id: *restored_item.as_uuid(),
                restored_version_id: *restored_version.as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                object: object.clone(),
                modified_at: record.display.modified_at.clone(),
            },
        )
        .unwrap();
        let resolve = intent_entry(
            connection,
            OperationId::new(),
            Some(resolved_item),
            None,
            None,
            1,
            &SyncIntent::Resolve {
                item_id: *resolved_item.as_uuid(),
                parent_id: *parent.as_uuid(),
                name: "winner.txt".to_owned(),
                restored_version_id: *restored_version.as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                object,
                modified_at: record.display.modified_at.clone(),
            },
        )
        .unwrap();

        assert_eq!(
            restore_items(&[restore, resolve]),
            BTreeSet::from([restored_item, resolved_item]),
            "a resolved conflict side releases its redundant staged source just like a restore"
        );
    }

    struct PeerFileScenario {
        fixture: crate::sync::test_support::TestConnection,
        remote: MemoryRemote,
        base_commit: CommitId,
        file: ItemRecord,
        peer_version: VersionId,
        peer_object: ObjectRef,
        peer_modified_at: String,
    }

    /// A local base containing A at `old.txt` and a committed peer containing
    /// equal-to-selection B at that same path. The ordinary agreement keeps
    /// inventory focused on the command's merged catalog transition.
    async fn peer_file_scenario(
        name: &str,
        base_bytes: &[u8],
        peer_bytes: &[u8],
    ) -> PeerFileScenario {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let base_commit = CommitId::new();
        let peer_commit = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let base_version = VersionId::new();
        let peer_version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            name,
            ItemKind::File,
            Some(base_version),
            base_revision,
        );
        let peer_file = ItemRecord {
            item_revision: peer_revision,
            content_version_id: Some(peer_version),
            content_operation: peer_revision,
            ..file.clone()
        };
        let (mut metadata, _, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), peer_file.clone()],
        )
        .await;
        let base_body = version_content_metadata(fixture.workspace, base_version, base_bytes);
        metadata.push((MetadataRecord::Version(base_version), base_body));
        let peer_body = version_content_metadata(fixture.workspace, peer_version, peer_bytes);
        let peer_record = format::from_version_bytes(&peer_body).unwrap();
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(peer_version) {
                *body = peer_body.clone();
            }
        }
        remote.seed_payload(peer_record.object_key.clone(), peer_bytes);
        remote.seed(name, peer_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"peer-head\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new(name.to_owned()).unwrap(),
            binding,
            file.item_id,
            peer_version,
            peer_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            base_commit,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let base_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(base_bytes)),
            Some(base_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &base_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(base_commit))
            .await
            .unwrap();
        std::fs::write(fixture.root.join(name), base_bytes).unwrap();
        PeerFileScenario {
            fixture,
            remote,
            base_commit,
            file,
            peer_version,
            peer_object: ObjectRef {
                key: peer_record.object_key,
                sha256: peer_record.sha256,
                size: peer_record.size,
                xet_file_id: peer_record.xet_file_id.unwrap(),
            },
            peer_modified_at: peer_record.display.modified_at,
        }
    }

    async fn enqueue_peer_resolve(scenario: &PeerFileScenario, operation: OperationId, name: &str) {
        let fixture = &scenario.fixture;
        let live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join(&scenario.file.name),
        )
        .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                scenario.file.item_id,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let base_json = fixture
            .account
            .get_common_base(
                fixture.connection,
                scenario.file.item_id,
                scenario.base_commit,
            )
            .await
            .unwrap()
            .map(|row| row.item_json);
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(scenario.file.item_id),
            Some(scenario.base_commit),
            base_json,
            observation.generation,
            &SyncIntent::Resolve {
                item_id: *scenario.file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: name.to_owned(),
                restored_version_id: *scenario.peer_version.as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                object: scenario.peer_object.clone(),
                modified_at: scenario.peer_modified_at.clone(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
    }

    async fn publish_descendant_content(
        context: &RoundContext<'_, MemoryRemote>,
        remote: &MemoryRemote,
        item: ItemId,
        version: VersionId,
        bytes: &[u8],
    ) -> PublicationCandidate {
        let parent = remote.read_head(context.cancel).await.unwrap().unwrap();
        let catalog_root = catalog_root_of(context, &parent).await.unwrap();
        let source = plan::RemoteDigests::new(remote, context.workspace);
        let mut digests = plan::DigestResolver::new(&source, context.cancel);
        let current = plan::build_remote_view(remote, catalog_root, &mut digests, context.cancel)
            .await
            .unwrap();
        let previous = current.get(item).unwrap().to_record();
        let old_revision = previous.item_revision;
        let revision = OperationId::new();
        let record = ItemRecord {
            item_revision: revision,
            content_version_id: Some(version),
            content_operation: revision,
            ..previous
        };
        let body = version_content_metadata(context.workspace, version, bytes);
        let version_record = format::from_version_bytes(&body).unwrap();
        remote.seed_payload(version_record.object_key.clone(), bytes);
        let operation = hfdrive_core::reconcile::RemoteOp {
            old_revision: Some(old_revision),
            record: record.clone(),
            change: format::ChangeKind::Content,
        };
        let mut planned = planned_round(context.workspace, vec![operation]);
        planned
            .plan
            .versions
            .push(hfdrive_core::reconcile::PlannedVersion {
                version_id: version,
                object: ObjectRef {
                    key: version_record.object_key,
                    sha256: version_record.sha256,
                    size: version_record.size,
                    xet_file_id: version_record.xet_file_id.unwrap(),
                },
                display: version_record.display,
            });
        planned.plan.changes = vec![format::ItemChange {
            item_id: item,
            change: format::ChangeKind::Content,
            old_revision: Some(old_revision),
            new_revision: record.item_revision,
        }];
        let (candidate, _) = build_candidate(
            context,
            &parent,
            &planned.plan.remote_ops,
            &planned.plan.changes,
            &planned.plan,
        )
        .await
        .unwrap();
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        assert!(matches!(
            remote
                .publish(&parent, candidate.clone(), context.cancel)
                .await
                .unwrap(),
            PublishResult::Committed(_)
        ));
        candidate
    }

    fn arm_post_rename_capture(root: std::path::PathBuf, name: &str, bytes: &'static [u8]) {
        let target = root.join(name);
        AFTER_POST_RENAME_EVIDENCE.with(|slot| {
            assert!(slot.borrow().is_none());
            *slot.borrow_mut() = Some(Box::new(move || {
                let original =
                    hfdrive_windows::filesystem::volume::query_file_state(&target).unwrap();
                UPDATE_CAPTURE_TARGET.with(|update| {
                    assert!(
                        update
                            .borrow_mut()
                            .replace((target.clone(), original))
                            .is_none()
                    );
                });
                UPDATE_CAPTURE_BYTES.with(|update| {
                    assert!(update.borrow_mut().replace(bytes.to_vec()).is_none());
                });
            }));
        });
    }

    #[tokio::test]
    async fn completed_converged_command_allows_a_newer_selected_version() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let operation = OperationId::new();
        let base_version = VersionId::new();
        let first_version = VersionId::new();
        let selected_version = VersionId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let base_record = item_record(
            item,
            Some(fixture.root_item),
            "same.txt",
            ItemKind::File,
            Some(base_version),
            OperationId::new(),
        );
        let base_state = hfdrive_core::reconcile::ItemState::from_record(
            &base_record,
            Some(hfdrive_core::storage::Sha256Digest::of(b"A")),
            Some(1),
        )
        .unwrap();
        let selected = |version| {
            let record = ItemRecord {
                content_version_id: Some(version),
                ..base_record.clone()
            };
            hfdrive_core::reconcile::ItemState::from_record(
                &record,
                Some(hfdrive_core::storage::Sha256Digest::of(b"B")),
                Some(1),
            )
            .unwrap()
        };
        let body = version_content_metadata(fixture.workspace, first_version, b"B");
        let object_record = format::from_version_bytes(&body).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            1,
            &SyncIntent::Restore {
                item_id: *item.as_uuid(),
                restored_version_id: *first_version.as_uuid(),
                version_id: *first_version.as_uuid(),
                object: ObjectRef {
                    key: object_record.object_key,
                    sha256: object_record.sha256,
                    size: object_record.size,
                    xet_file_id: object_record.xet_file_id.unwrap(),
                },
                modified_at: object_record.display.modified_at,
            },
        )
        .unwrap();
        let mut first = planned_round(fixture.workspace, Vec::new());
        let first_sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root), base_state.clone()]).unwrap()),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), selected(first_version)]).unwrap(),
            ),
            intents: Vec::new(),
        };
        plan_enqueue_only_updates(
            &context,
            std::slice::from_ref(&entry),
            &first_sources,
            &mut first.plan,
            false,
        )
        .unwrap();
        let first_action = first.plan.local_actions[0].action_id;
        let facts = HashMap::from([(
            first_action,
            ActionFacts {
                source_path: Some(std::path::PathBuf::from("same.txt")),
                target_path: Some(std::path::PathBuf::from("same.txt")),
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
            },
        )]);
        plan::persist_plan_records(&fixture.account, fixture.connection, &first.plan, &facts)
            .await
            .unwrap();
        fixture
            .account
            .set_local_action_state(fixture.connection, first_action, LocalActionState::Applied)
            .await
            .unwrap();

        let mut selected_round = planned_round(fixture.workspace, Vec::new());
        let selected_sources = PlanSources {
            base: first_sources.base.clone(),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), selected(selected_version)]).unwrap(),
            ),
            intents: Vec::new(),
        };
        plan_enqueue_only_updates(
            &context,
            &[entry],
            &selected_sources,
            &mut selected_round.plan,
            true,
        )
        .unwrap();
        let selected_action = selected_round.plan.local_actions[0].action_id;
        assert_ne!(first_action, selected_action);
        let selected_facts = HashMap::from([(
            selected_action,
            ActionFacts {
                source_path: Some(std::path::PathBuf::from("same.txt")),
                target_path: Some(std::path::PathBuf::from("same.txt")),
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
            },
        )]);
        plan::persist_plan_records(
            &fixture.account,
            fixture.connection,
            &selected_round.plan,
            &selected_facts,
        )
        .await
        .unwrap();
        let rows = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| {
            row.action_id == first_action
                && row.new_version == Some(first_version)
                && row.state == LocalActionState::Applied
        }));
        assert!(rows.iter().any(|row| {
            row.action_id == selected_action && row.new_version == Some(selected_version)
        }));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn file_resolve_plans_update_from_actual_base_not_command_proof() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let current_version = VersionId::new();
        let current_bytes = b"current local bytes";
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old-name.txt",
            ItemKind::File,
            Some(current_version),
            revision,
        );
        let current = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(current_bytes)),
            Some(current_bytes.len() as u64),
        )
        .unwrap();
        let base = Arc::new(CatalogView::new(vec![item_state(&root), current]).unwrap());
        let historical_version = VersionId::new();
        let historical_bytes = b"chosen historical bytes";
        let historical_body =
            version_content_metadata(fixture.workspace, historical_version, historical_bytes);
        let historical = format::from_version_bytes(&historical_body).unwrap();
        let resolve_version = VersionId::new();
        let operation = OperationId::new();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(file.item_id),
            None,
            None,
            1,
            &SyncIntent::Resolve {
                item_id: *file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "chosen-name.txt".to_owned(),
                restored_version_id: *historical_version.as_uuid(),
                version_id: *resolve_version.as_uuid(),
                object: ObjectRef {
                    key: historical.object_key.clone(),
                    sha256: historical.sha256,
                    size: historical.size,
                    xet_file_id: historical.xet_file_id.clone().unwrap(),
                },
                modified_at: historical.display.modified_at.clone(),
            },
        )
        .unwrap();
        let target_record = ItemRecord {
            name: "chosen-name.txt".to_owned(),
            item_revision: operation,
            content_version_id: Some(resolve_version),
            content_operation: operation,
            location_operation: operation,
            ..file.clone()
        };
        let mut planned = planned_round(
            fixture.workspace,
            vec![hfdrive_core::reconcile::RemoteOp {
                record: target_record,
                change: format::ChangeKind::Content,
                old_revision: Some(revision),
            }],
        );
        planned
            .plan
            .versions
            .push(hfdrive_core::reconcile::PlannedVersion {
                version_id: resolve_version,
                object: ObjectRef {
                    key: historical.object_key,
                    sha256: historical.sha256,
                    size: historical.size,
                    xet_file_id: historical.xet_file_id.clone().unwrap(),
                },
                display: historical.display.clone(),
            });
        let sources = PlanSources {
            base,
            remote: Arc::new(CatalogView::default()),
            intents: Vec::new(),
        };

        plan_enqueue_only_updates(&context, &[entry], &sources, &mut planned.plan, false).unwrap();
        assert_eq!(
            planned.plan.local_actions.len(),
            2,
            "the rename is independently recoverable before the fallible version lookup"
        );
        let rename = &planned.plan.local_actions[0];
        assert_eq!(
            rename.action,
            hfdrive_core::reconcile::LocalActionKind::Rename
        );
        assert_eq!(rename.expected.as_ref().unwrap().name, "old-name.txt");
        assert_eq!(rename.target.as_ref().unwrap().name, "chosen-name.txt");
        let update = &planned.plan.local_actions[1];
        assert_eq!(
            update.action,
            hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder
        );
        let expected = update.expected.as_ref().unwrap();
        let target = update.target.as_ref().unwrap();
        assert_eq!(expected.name, "chosen-name.txt");
        assert_eq!(
            expected.content_version_id,
            Some(current_version),
            "the update expects the post-rename object with its old content"
        );
        assert_eq!(target.name, "chosen-name.txt");
        assert_eq!(target.content_version_id, Some(resolve_version));
        assert_eq!(
            target.content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(historical_bytes))
        );

        // If the peer already committed the selected bytes, there is no new
        // remote operation or fresh version binding. The command must still
        // materialize that existing version instead of closing with A local.
        let committed_record = ItemRecord {
            name: "chosen-name.txt".to_owned(),
            content_version_id: Some(historical_version),
            ..file.clone()
        };
        let committed_state = hfdrive_core::reconcile::ItemState::from_record(
            &committed_record,
            Some(hfdrive_core::storage::Sha256Digest::of(historical_bytes)),
            Some(historical_bytes.len() as u64),
        )
        .unwrap();
        let converged_sources = PlanSources {
            base: sources.base.clone(),
            remote: Arc::new(CatalogView::new(vec![item_state(&root), committed_state]).unwrap()),
            intents: Vec::new(),
        };
        let historical = format::from_version_bytes(&historical_body).unwrap();
        let converged_entry = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(file.item_id),
            None,
            None,
            1,
            &SyncIntent::Resolve {
                item_id: *file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "chosen-name.txt".to_owned(),
                restored_version_id: *historical_version.as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                object: ObjectRef {
                    key: historical.object_key,
                    sha256: historical.sha256,
                    size: historical.size,
                    xet_file_id: historical.xet_file_id.unwrap(),
                },
                modified_at: historical.display.modified_at,
            },
        )
        .unwrap();
        let mut converged = planned_round(fixture.workspace, Vec::new());
        plan_enqueue_only_updates(
            &context,
            &[converged_entry],
            &converged_sources,
            &mut converged.plan,
            false,
        )
        .unwrap();
        assert!(converged.plan.remote_ops.is_empty());
        assert_eq!(converged.plan.local_actions.len(), 2);
        assert_eq!(
            converged.plan.local_actions[1]
                .target
                .as_ref()
                .unwrap()
                .content_version_id,
            Some(historical_version),
            "the already-committed peer binding is the final placeholder identity"
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn uncaptured_edit_blocks_converged_restore_materialization() {
        let scenario = peer_file_scenario("old.txt", b"A", b"B").await;
        let fixture = &scenario.fixture;
        let remote = &scenario.remote;
        std::fs::write(fixture.root.join("old.txt"), b"uncaptured C").unwrap();
        let live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("old.txt"))
                .unwrap();
        let base_json = fixture
            .account
            .get_common_base(
                fixture.connection,
                scenario.file.item_id,
                scenario.base_commit,
            )
            .await
            .unwrap()
            .map(|row| row.item_json);
        let edit_observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                scenario.file.item_id,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let edit = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(scenario.file.item_id),
            Some(scenario.base_commit),
            base_json.clone(),
            edit_observation.generation,
            &SyncIntent::Content {
                item_id: *scenario.file.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, edit, None)
            .await
            .unwrap();
        let restore_observation = fixture
            .account
            .bump_observation(fixture.connection, scenario.file.item_id, None)
            .await
            .unwrap();
        let restore_operation = OperationId::new();
        let restore = intent_entry(
            fixture.connection,
            restore_operation,
            Some(scenario.file.item_id),
            Some(scenario.base_commit),
            base_json,
            restore_observation.generation,
            &SyncIntent::Restore {
                item_id: *scenario.file.item_id.as_uuid(),
                restored_version_id: *scenario.peer_version.as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                object: scenario.peer_object.clone(),
                modified_at: scenario.peer_modified_at.clone(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, restore, None)
            .await
            .unwrap();
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("old.txt"), live))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(bytes.borrow_mut().replace(b"B".to_vec()).is_none());
        });
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(fixture, remote, &scheduler, &cancel, &echo);

        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.applied_local_actions, 0);
        assert_eq!(
            std::fs::read(fixture.root.join("old.txt")).unwrap(),
            b"uncaptured C"
        );
        assert!(
            fixture
                .account
                .list_local_actions(fixture.connection, None)
                .await
                .unwrap()
                .is_empty(),
            "the command-added update is filtered after planning just like the core update"
        );
        assert!(
            UPDATE_CAPTURE_TARGET
                .with(|target| target.borrow_mut().take())
                .is_some()
        );
        assert!(
            UPDATE_CAPTURE_BYTES
                .with(|bytes| bytes.borrow_mut().take())
                .is_some()
        );
        assert_ne!(
            fixture
                .account
                .outbox_entry(fixture.connection, restore_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        assert!(remote.published_candidates().is_empty());
        drop(context);
        drop(fixture);
        drop(remote);
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn merged_peer_resolve_applies_final_record_on_first_head_success() {
        let scenario = peer_file_scenario("old.txt", b"A", b"B").await;
        let fixture = &scenario.fixture;
        let remote = &scenario.remote;
        let operation = OperationId::new();
        enqueue_peer_resolve(&scenario, operation, "new.txt").await;
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        arm_post_rename_capture(fixture.root.clone(), "new.txt", b"B");
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(fixture, remote, &scheduler, &cancel, &echo);

        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.applied_local_actions, 2);
        assert!(!fixture.root.join("old.txt").exists());
        assert_eq!(std::fs::read(fixture.root.join("new.txt")).unwrap(), b"B");
        assert_eq!(remote.bytes_of("new.txt").unwrap().as_ref(), b"B");
        assert_eq!(remote.published_candidates().len(), 1);
        let candidate = remote.published_candidates().remove(0);
        let sealed = sealed_matches_candidate(&context, &candidate).await;
        let final_item = sealed.get(scenario.file.item_id).unwrap();
        assert_eq!(final_item.name, "new.txt");
        assert_eq!(
            final_item.content_version_id,
            Some(scenario.peer_version),
            "equal peer bytes reuse the final merged version, not the proposed Resolve version"
        );
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                scenario.file.item_id,
                scenario.peer_version,
            ))
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(actions.len(), 2);
        let update = actions
            .iter()
            .find(|action| action.kind == StateActionKind::UpdatePlaceholder)
            .unwrap();
        assert!(update.expected_usn.is_some());
        assert_eq!(update.state, LocalActionState::Applied);
        drop(context);
        drop(fixture);
        drop(remote);
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn lost_head_reconstructs_resolve_rename_and_update_from_recovered_base() {
        let scenario = peer_file_scenario("old.txt", b"A", b"B").await;
        let fixture = &scenario.fixture;
        let remote = &scenario.remote;
        let operation = OperationId::new();
        enqueue_peer_resolve(&scenario, operation, "new.txt").await;
        remote.script_landed_ambiguous_publication();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(fixture, remote, &scheduler, &cancel, &echo);

        run_round(&context, true).await.unwrap();
        assert_eq!(std::fs::read(fixture.root.join("old.txt")).unwrap(), b"A");
        assert!(
            fixture
                .account
                .list_local_actions(fixture.connection, None)
                .await
                .unwrap()
                .is_empty(),
            "the lost HEAD response precedes every runnable action row"
        );

        // The command committed old:A -> new:B, but a peer selected C at the
        // new path before this client reopened. Recovery must reconstruct the
        // physical old->new rename followed by the selected A->C update.
        let descendant_version = VersionId::new();
        let descendant = publish_descendant_content(
            &context,
            remote,
            scenario.file.item_id,
            descendant_version,
            b"C",
        )
        .await;
        remote.seed("new.txt", b"C", Some("2026-12-04T00:00:01Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement_at_revision(
            &hfdrive_core::storage::OrdinaryPath::new("new.txt".to_owned()).unwrap(),
            binding,
            scenario.file.item_id,
            descendant_version,
            descendant.commit.changes[0].new_revision,
            1_000_000,
        );
        arm_post_rename_capture(fixture.root.clone(), "new.txt", b"C");
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.published_operations, vec![operation]);
        assert_eq!(recovered.applied_local_actions, 2);
        assert!(!fixture.root.join("old.txt").exists());
        assert_eq!(std::fs::read(fixture.root.join("new.txt")).unwrap(), b"C");
        assert_eq!(remote.published_candidates().len(), 2);
        let sealed = sealed_matches_candidate(&context, &descendant).await;
        let final_item = sealed.get(scenario.file.item_id).unwrap();
        assert_eq!(final_item.name, "new.txt");
        assert_eq!(final_item.content_version_id, Some(descendant_version));
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                scenario.file.item_id,
                descendant_version,
            ))
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(actions.len(), 2);
        assert!(
            actions
                .iter()
                .all(|action| action.state == LocalActionState::Applied)
        );
        drop(context);
        drop(fixture);
        drop(remote);
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn requeued_rename_edit_uploads_from_the_proven_destination() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let (metadata, _, head) =
            committed_catalog(fixture.workspace, CommitId::new(), &[root]).await;
        remote.serve_catalog(head, metadata);
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let action_id = ActionId::new();
        let operation = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        std::fs::write(fixture.root.join("old.txt"), b"before").unwrap();
        let before =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("old.txt"))
                .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                item,
                before.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: item,
                parent_id: Some(fixture.root_item),
                name: "old.txt".to_owned(),
                name_key: "old.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: operation,
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(item),
            kind: StateActionKind::Rename,
            expected_file_id: Some(hex_file_id(&before.identity.file_id)),
            expected_generation: Some(observation.generation),
            expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
            old_version: Some(VersionId::new()),
            new_version: Some(VersionId::new()),
            source_path: Some(std::path::PathBuf::from("old.txt")),
            target_path: Some(std::path::PathBuf::from("new.txt")),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        std::fs::rename(fixture.root.join("old.txt"), fixture.root.join("new.txt")).unwrap();
        std::fs::write(fixture.root.join("new.txt"), b"edited destination").unwrap();

        assert!(record_requeued_intent(&context, &row).await.unwrap());
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(&context, &entry).await.unwrap();

        let uploaded = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.state, OutboxState::PayloadReady);
        assert_eq!(
            uploaded.object_ref.unwrap().sha256,
            hfdrive_core::storage::Sha256Digest::of(b"edited destination"),
            "capture consumes the journaled destination, not the stale registry source"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn combined_resolve_update_accepts_durable_post_rename_guard() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let old_version = VersionId::new();
        let new_version = VersionId::new();
        let old_path = std::path::PathBuf::from("old-name.txt");
        let new_path = std::path::PathBuf::from("chosen-name.txt");
        std::fs::write(fixture.root.join(&old_path), b"old bytes").unwrap();
        let before =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(&old_path))
                .unwrap();
        std::fs::rename(fixture.root.join(&old_path), fixture.root.join(&new_path)).unwrap();
        let after =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(&new_path))
                .unwrap();
        let rename = LocalAction {
            connection_id: fixture.connection,
            action_id: ActionId::new(),
            item_id: Some(item),
            kind: StateActionKind::Rename,
            expected_file_id: Some(hex_file_id(&before.identity.file_id)),
            expected_generation: Some(7),
            expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
            old_version: Some(old_version),
            new_version: Some(new_version),
            source_path: Some(old_path),
            target_path: Some(new_path.clone()),
            recovery_path: None,
            state: LocalActionState::Pending,
        };
        fixture
            .account
            .record_local_action(rename.clone())
            .await
            .unwrap();
        fixture
            .account
            .set_local_action_state(
                fixture.connection,
                rename.action_id,
                LocalActionState::Applied,
            )
            .await
            .unwrap();
        let update = LocalAction {
            action_id: ActionId::new(),
            kind: StateActionKind::UpdatePlaceholder,
            expected_usn: after.usn.and_then(|usn| u64::try_from(usn).ok()),
            source_path: Some(new_path.clone()),
            ..rename
        };
        let (live, _, _) = expected_guard_state(&context, &update)
            .await
            .unwrap()
            .expect("the durable post-rename USN binds the same moved object");
        assert_eq!(live, after);
        std::fs::write(fixture.root.join(&new_path), b"destination edit").unwrap();
        assert!(
            expected_guard_state(&context, &update)
                .await
                .unwrap()
                .is_none(),
            "an edit after the durable post-move evidence refuses invalidation"
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn combined_resolve_rejects_edit_after_post_rename_evidence() {
        let fixture = connection_fixture().await;
        let old_version = VersionId::new();
        let remote = HeadOnlyRemote {
            records: vec![(
                MetadataRecord::Version(old_version),
                version_content_metadata(fixture.workspace, old_version, b"A"),
            )],
            ..Default::default()
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let item = ItemId::new();
        let new_version = VersionId::new();
        let old_path = std::path::PathBuf::from("old.txt");
        let new_path = std::path::PathBuf::from("new.txt");
        std::fs::write(fixture.root.join(&old_path), b"A").unwrap();
        let before =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(&old_path))
                .unwrap();
        let observation = fixture
            .account
            .bump_observation(
                fixture.connection,
                item,
                before.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let revision = OperationId::new();
        let old_record = item_record(
            item,
            Some(fixture.root_item),
            "old.txt",
            ItemKind::File,
            Some(old_version),
            revision,
        );
        let old_state = hfdrive_core::reconcile::ItemState::from_record(
            &old_record,
            Some(hfdrive_core::storage::Sha256Digest::of(b"A")),
            Some(1),
        )
        .unwrap();
        let target_record = ItemRecord {
            name: "new.txt".to_owned(),
            item_revision: revision,
            content_version_id: Some(new_version),
            content_operation: revision,
            location_operation: revision,
            ..old_record.clone()
        };
        let target = hfdrive_core::reconcile::ItemState::from_record(
            &target_record,
            Some(hfdrive_core::storage::Sha256Digest::of(b"B")),
            Some(1),
        )
        .unwrap();
        let post_rename_expected = hfdrive_core::reconcile::ItemState::from_record(
            &ItemRecord {
                name: "new.txt".to_owned(),
                ..old_record
            },
            Some(hfdrive_core::storage::Sha256Digest::of(b"A")),
            Some(1),
        )
        .unwrap();
        let rename_id = ActionId::new();
        let update_id = plan::post_rename_update_id(rename_id).unwrap();
        let mut planned = planned_round(fixture.workspace, Vec::new());
        planned.plan.local_actions = vec![
            hfdrive_core::reconcile::LocalAction {
                action_id: rename_id,
                item_id: item,
                action: hfdrive_core::reconcile::LocalActionKind::Rename,
                expected: Some(old_state),
                target: Some(target.clone()),
                local_alias: None,
            },
            hfdrive_core::reconcile::LocalAction {
                action_id: update_id,
                item_id: item,
                action: hfdrive_core::reconcile::LocalActionKind::UpdatePlaceholder,
                expected: Some(post_rename_expected),
                target: Some(target),
                local_alias: None,
            },
        ];
        let file_id = hex_file_id(&before.identity.file_id);
        let facts = HashMap::from([
            (
                rename_id,
                ActionFacts {
                    source_path: Some(old_path),
                    target_path: Some(new_path.clone()),
                    expected_file_id: Some(file_id.clone()),
                    expected_generation: Some(observation.generation),
                    expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
                },
            ),
            (
                update_id,
                ActionFacts {
                    source_path: Some(new_path.clone()),
                    target_path: Some(new_path.clone()),
                    expected_file_id: Some(file_id),
                    expected_generation: Some(observation.generation),
                    expected_usn: None,
                },
            ),
        ]);
        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .local_action(fixture.connection, update_id)
                .await
                .unwrap()
                .is_none(),
            "the update waits for actual post-move evidence"
        );
        let edited_path = fixture.root.join(&new_path);
        AFTER_POST_RENAME_EVIDENCE.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move || {
                std::fs::write(&edited_path, b"destination edit").unwrap();
                let edited =
                    hfdrive_windows::filesystem::volume::query_file_state(&edited_path).unwrap();
                UPDATE_CAPTURE_TARGET.with(|target| {
                    *target.borrow_mut() = Some((edited_path.clone(), edited));
                });
                UPDATE_CAPTURE_BYTES.with(|bytes| *bytes.borrow_mut() = Some(b"B".to_vec()));
            }));
        });

        let outcome = execute_pending_actions(&context).await.unwrap();
        assert_eq!(
            outcome,
            LocalActionOutcome {
                applied: 1,
                requeued: 1,
            }
        );
        assert_eq!(
            std::fs::read(fixture.root.join(&new_path)).unwrap(),
            b"destination edit"
        );
        let update = fixture
            .account
            .local_action(fixture.connection, update_id)
            .await
            .unwrap()
            .unwrap();
        assert!(update.expected_usn.is_some());
        assert_eq!(update.state, LocalActionState::Requeued);
        assert!(
            UPDATE_CAPTURE_TARGET
                .with(|target| target.borrow_mut().take())
                .is_some()
        );
        assert!(
            UPDATE_CAPTURE_BYTES
                .with(|bytes| bytes.borrow_mut().take())
                .is_some()
        );
        let replacement = OperationId::from_uuid(*update_id.as_uuid()).unwrap();
        assert!(
            fixture
                .account
                .outbox_entry(fixture.connection, replacement)
                .await
                .unwrap()
                .is_some(),
            "the edited destination becomes fresh local work, never an invalidated placeholder"
        );
        drop(context);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn landed_restore_and_captured_create_apply_historical_bytes_and_identity() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let current_version = VersionId::new();
        let historical_version = VersionId::new();
        let restore_version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "history.txt",
            ItemKind::File,
            Some(current_version),
            base_revision,
        );
        let current_bytes = b"current Explorer bytes";
        let historical_bytes = b"historical restored bytes";
        let (mut metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let current_body =
            version_content_metadata(fixture.workspace, current_version, current_bytes);
        let current_object = format::from_version_bytes(&current_body)
            .unwrap()
            .object_key;
        let historical_body =
            version_content_metadata(fixture.workspace, historical_version, historical_bytes);
        let historical = format::from_version_bytes(&historical_body).unwrap();
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(current_version) {
                *body = current_body.clone();
            }
        }
        metadata.push((MetadataRecord::Version(historical_version), historical_body));
        remote.seed_payload(current_object, current_bytes);
        remote.seed_payload(historical.object_key.clone(), historical_bytes);
        remote.seed("history.txt", current_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("history.txt".to_owned()).unwrap(),
            binding,
            file.item_id,
            current_version,
            base_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let current_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(current_bytes)),
            Some(current_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &current_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("history.txt"), current_bytes).unwrap();
        let original = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("history.txt"),
        )
        .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                original.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let restore_operation = OperationId::new();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let restore = intent_entry(
            fixture.connection,
            restore_operation,
            Some(file.item_id),
            Some(initial),
            base_json,
            observation.generation,
            &SyncIntent::Restore {
                item_id: *file.item_id.as_uuid(),
                restored_version_id: *historical_version.as_uuid(),
                version_id: *restore_version.as_uuid(),
                object: ObjectRef {
                    key: historical.object_key.clone(),
                    sha256: historical.sha256,
                    size: historical.size,
                    xet_file_id: historical.xet_file_id.clone().unwrap(),
                },
                modified_at: historical.display.modified_at.clone(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, restore, None)
            .await
            .unwrap();
        let create_bytes = b"captured create";
        let (created, create_operation, create_version) = stage_new_file(
            &fixture,
            &context,
            initial,
            "captured-create.txt",
            create_bytes,
        )
        .await;
        remote.script_landed_ambiguous_publication();
        run_round(&context, true).await.unwrap();
        assert_eq!(
            std::fs::read(fixture.root.join("history.txt")).unwrap(),
            current_bytes,
            "enqueueing a restore does not mutate Explorer"
        );

        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("captured-create.txt"),
                        apply::file_identity(fixture.workspace, created, create_version),
                    ))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("history.txt"), original))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(
                bytes
                    .borrow_mut()
                    .replace(historical_bytes.to_vec())
                    .is_none()
            );
        });
        let recovered = run_round(&context, true).await.unwrap();
        assert_eq!(recovered.applied_local_actions, 1);
        assert_eq!(
            std::fs::read(fixture.root.join("history.txt")).unwrap(),
            historical_bytes
        );
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                file.item_id,
                restore_version,
            )),
            "the restored placeholder receives the fresh remote version identity"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("captured-create.txt")).unwrap(),
            create_bytes
        );
        assert_eq!(
            remote.bytes_of("history.txt").unwrap().as_ref(),
            historical_bytes
        );
        assert!(UPDATE_CAPTURE_TARGET.with(|target| target.borrow().is_none()));
        assert!(UPDATE_CAPTURE_BYTES.with(|bytes| bytes.borrow().is_none()));
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(file.item_id).unwrap().content_version_id,
            Some(restore_version)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn successful_restore_and_resolve_apply_bytes_and_identity_on_first_response() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let current_version = VersionId::new();
        let historical_version = VersionId::new();
        let restore_version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "history.txt",
            ItemKind::File,
            Some(current_version),
            base_revision,
        );
        let current_bytes = b"current Explorer bytes";
        let historical_bytes = b"different historical bytes";
        let (mut metadata, _catalog_root, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let current_body =
            version_content_metadata(fixture.workspace, current_version, current_bytes);
        let current_object = format::from_version_bytes(&current_body)
            .unwrap()
            .object_key;
        let historical_body =
            version_content_metadata(fixture.workspace, historical_version, historical_bytes);
        let historical = format::from_version_bytes(&historical_body).unwrap();
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(current_version) {
                *body = current_body.clone();
            }
        }
        metadata.push((MetadataRecord::Version(historical_version), historical_body));
        remote.seed_payload(current_object, current_bytes);
        remote.seed_payload(historical.object_key.clone(), historical_bytes);
        remote.seed("history.txt", current_bytes, Some("2026-12-04T00:00:00Z"));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &hfdrive_core::storage::OrdinaryPath::new("history.txt".to_owned()).unwrap(),
            binding,
            file.item_id,
            current_version,
            base_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let current_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(current_bytes)),
            Some(current_bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &current_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("history.txt"), current_bytes).unwrap();
        let original = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("history.txt"),
        )
        .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                original.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let restore_operation = OperationId::new();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        let base_json = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, initial)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let restore = intent_entry(
            fixture.connection,
            restore_operation,
            Some(file.item_id),
            Some(initial),
            base_json,
            observation.generation,
            &SyncIntent::Restore {
                item_id: *file.item_id.as_uuid(),
                restored_version_id: *historical_version.as_uuid(),
                version_id: *restore_version.as_uuid(),
                object: ObjectRef {
                    key: historical.object_key.clone(),
                    sha256: historical.sha256,
                    size: historical.size,
                    xet_file_id: historical.xet_file_id.clone().unwrap(),
                },
                modified_at: historical.display.modified_at.clone(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, restore, None)
            .await
            .unwrap();
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("history.txt"), original))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(
                bytes
                    .borrow_mut()
                    .replace(historical_bytes.to_vec())
                    .is_none()
            );
        });

        let outcome = run_round(&context, true).await.unwrap();
        assert_eq!(outcome.applied_local_actions, 1);
        assert_eq!(
            std::fs::read(fixture.root.join("history.txt")).unwrap(),
            historical_bytes
        );
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                file.item_id,
                restore_version,
            ))
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, restore_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        assert!(UPDATE_CAPTURE_TARGET.with(|target| target.borrow().is_none()));
        assert!(UPDATE_CAPTURE_BYTES.with(|bytes| bytes.borrow().is_none()));
        assert_eq!(remote.published_candidates().len(), 1);
        let candidates = remote.published_candidates();
        let sealed = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(
            sealed.get(file.item_id).unwrap().content_version_id,
            Some(restore_version)
        );

        // File Resolve has the same enqueue-only contract. Reuse the now
        // sealed restore as the actual local base and choose the original
        // current bytes, which differ from the bytes just materialized.
        let resolve_version = VersionId::new();
        let resolve_operation = OperationId::new();
        let resolve_observation = fixture
            .account
            .bump_observation(fixture.connection, file.item_id, None)
            .await
            .unwrap();
        let resolve_base = candidates[0].commit.commit_id;
        let resolve_base_json = fixture
            .account
            .get_common_base(fixture.connection, file.item_id, resolve_base)
            .await
            .unwrap()
            .map(|row| row.item_json);
        let current = format::from_version_bytes(&current_body).unwrap();
        let resolve = intent_entry(
            fixture.connection,
            resolve_operation,
            Some(file.item_id),
            Some(resolve_base),
            resolve_base_json,
            resolve_observation.generation,
            &SyncIntent::Resolve {
                item_id: *file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "history.txt".to_owned(),
                restored_version_id: *current_version.as_uuid(),
                version_id: *resolve_version.as_uuid(),
                object: ObjectRef {
                    key: current.object_key,
                    sha256: current.sha256,
                    size: current.size,
                    xet_file_id: current.xet_file_id.clone().unwrap(),
                },
                modified_at: current.display.modified_at.clone(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, resolve, None)
            .await
            .unwrap();
        let before_resolve = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("history.txt"),
        )
        .unwrap();
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("history.txt"), before_resolve))
                    .is_none()
            );
        });
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(bytes.borrow_mut().replace(current_bytes.to_vec()).is_none());
        });
        let resolved = run_round(&context, true).await.unwrap();
        assert_eq!(resolved.applied_local_actions, 1);
        assert_eq!(
            std::fs::read(fixture.root.join("history.txt")).unwrap(),
            current_bytes
        );
        assert_eq!(
            CAPTURED_UPDATE_IDENTITY.with(|identity| identity.borrow_mut().take()),
            Some(apply::file_identity(
                fixture.workspace,
                file.item_id,
                resolve_version,
            ))
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, resolve_operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        assert!(UPDATE_CAPTURE_TARGET.with(|target| target.borrow().is_none()));
        assert!(UPDATE_CAPTURE_BYTES.with(|bytes| bytes.borrow().is_none()));
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let sealed = sealed_matches_candidate(&context, &candidates[1]).await;
        assert_eq!(
            sealed.get(file.item_id).unwrap().content_version_id,
            Some(resolve_version)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn converged_equal_bytes_mark_the_selected_version_identity() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let selected_version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "equal.txt",
            ItemKind::File,
            Some(selected_version),
            revision,
        );
        let bytes = b"same";
        let digest = hfdrive_core::storage::Sha256Digest::of(bytes);
        let (metadata, _catalog_root, head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root.clone(), file.clone()],
        )
        .await
        .unwrap();
        let selected_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(digest),
            Some(bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &selected_state,
                &[],
            ))
            .await
            .unwrap();

        // The local capture has exactly the selected catalog's bytes but a
        // different, omitted local version ID. In-sync marking must use the
        // selected version rather than manufacturing an identity for the
        // intent's unpublished version record.
        let omitted_version = VersionId::new();
        assert_ne!(omitted_version, selected_version);
        let upload = UploadId::new();
        let operation = OperationId::new();
        std::fs::write(fixture.root.join("equal.txt"), bytes).unwrap();
        let base_json = String::from_utf8(format::to_item_record_bytes(&file).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(file.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Content {
                item_id: *file.item_id.as_uuid(),
                content: PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *omitted_version.as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        upload_entry(&context, &entry).await.unwrap();
        let ready = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let planned = planned_round(fixture.workspace, Vec::new()).plan;
        let committed = CatalogView::new(vec![item_state(&root), selected_state]).unwrap();
        MARK_TARGET.with(|expected| {
            assert!(
                expected
                    .borrow_mut()
                    .replace((
                        fixture.root.join("equal.txt"),
                        hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                            fixture.workspace,
                            file.item_id,
                            selected_version,
                        ),
                    ))
                    .is_none()
            );
        });

        mark_entry_in_sync(&context, &ready, &planned, &committed, &[])
            .await
            .unwrap();
        assert!(MARK_TARGET.with(|expected| expected.borrow().is_none()));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn coalesced_hub_edit_and_local_move_builds_parent_before_child_candidate() {
        use hfdrive_core::reconcile::RemoteOp;

        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(8, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let hub_revision = OperationId::new();
        let move_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let original = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "notes.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let directory = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "new-directory",
            ItemKind::Directory,
            None,
            move_revision,
        );
        let hub_version = VersionId::new();
        let hub_edit = ItemRecord {
            content_version_id: Some(hub_version),
            item_revision: hub_revision,
            content_operation: hub_revision,
            location_operation: hub_revision,
            ..original.clone()
        };
        let moved = ItemRecord {
            parent_id: Some(directory.item_id),
            content_version_id: Some(hub_version),
            item_revision: move_revision,
            content_operation: hub_revision,
            location_operation: move_revision,
            ..original.clone()
        };
        let actual = CatalogView::new(vec![item_state(&root), item_state(&original)]).unwrap();
        let (metadata, _catalog_root, head) = committed_catalog(
            fixture.workspace,
            initial,
            &[root.clone(), original.clone()],
        )
        .await;
        remote.serve_catalog(head.clone(), metadata);

        // The core plan has the new directory first. Coalescing the ordinary
        // Hub edit takes the child's final claim out of that order and leaves
        // the local directory creation behind it.
        let mut planned = planned_round(
            fixture.workspace,
            vec![
                create_op(directory.clone()),
                RemoteOp {
                    record: moved.clone(),
                    change: format::ChangeKind::Content,
                    old_revision: Some(base_revision),
                },
            ],
        );
        let ordinary = ordinary_work::OrdinaryOverlay {
            ops: vec![RemoteOp {
                record: hub_edit,
                change: format::ChangeKind::Content,
                old_revision: Some(base_revision),
            }],
            ..Default::default()
        };
        ordinary_work::coalesce(&actual, &ordinary, &mut planned.plan).unwrap();
        assert_eq!(planned.plan.remote_ops[0].record.item_id, original.item_id);
        assert_eq!(planned.plan.remote_ops[1].record.item_id, directory.item_id);

        order_remote_operation_dependencies(&actual, &mut planned.plan).unwrap();
        assert_eq!(planned.plan.remote_ops[0].record.item_id, directory.item_id);
        assert_eq!(planned.plan.remote_ops[1].record.item_id, original.item_id);

        // This is the real catalog writer boundary: inserting the moved file
        // before its new parent would reject the candidate rather than merely
        // produce a differently ordered commit summary.
        let batch = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap()
            .remove(0);
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let (candidate, _bundle) = build_candidate(
            &context,
            &head,
            &batch.remote_ops,
            &batch.changes,
            &planned.plan,
        )
        .await
        .unwrap();
        assert_eq!(candidate.commit.operation_ids, batch.operation_ids);
        assert_eq!(candidate.commit.changes, batch.changes);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn coalesced_name_claim_retains_vacating_order_and_batch_dependency() {
        use hfdrive_core::reconcile::RemoteOp;

        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(8, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let hub_revision = OperationId::new();
        let move_a_revision = OperationId::new();
        let move_b_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let a = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "a",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let b = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "b",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let hub_version = VersionId::new();
        let hub_edit = ItemRecord {
            content_version_id: Some(hub_version),
            item_revision: hub_revision,
            content_operation: hub_revision,
            ..a.clone()
        };
        let moved_a = ItemRecord {
            name: "b".to_owned(),
            content_version_id: Some(hub_version),
            item_revision: move_a_revision,
            content_operation: hub_revision,
            location_operation: move_a_revision,
            ..a.clone()
        };
        let moved_b = ItemRecord {
            name: "c".to_owned(),
            item_revision: move_b_revision,
            location_operation: move_b_revision,
            ..b.clone()
        };
        let committed =
            CatalogView::new(vec![item_state(&root), item_state(&a), item_state(&b)]).unwrap();
        let (metadata, _catalog_root, head) = committed_catalog(
            fixture.workspace,
            initial,
            &[root.clone(), a.clone(), b.clone()],
        )
        .await;
        remote.serve_catalog(head.clone(), metadata);

        // The core planner correctly emits b->c before a->b. Coalescing the
        // ordinary Hub edit to a pulls its final a->b record to the front;
        // neither that final content nor the reordering may lose b's edge.
        let mut planned = planned_round(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: moved_b.clone(),
                    change: format::ChangeKind::Location,
                    old_revision: Some(base_revision),
                },
                RemoteOp {
                    record: moved_a.clone(),
                    change: format::ChangeKind::Content,
                    old_revision: Some(base_revision),
                },
            ],
        );
        let ordinary = ordinary_work::OrdinaryOverlay {
            ops: vec![RemoteOp {
                record: hub_edit,
                change: format::ChangeKind::Content,
                old_revision: Some(base_revision),
            }],
            ..Default::default()
        };
        ordinary_work::coalesce(&committed, &ordinary, &mut planned.plan).unwrap();
        assert_eq!(planned.plan.remote_ops[0].record.item_id, a.item_id);
        assert_eq!(planned.plan.remote_ops[1].record.item_id, b.item_id);

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let error = build_candidate(
            &context,
            &head,
            &planned.plan.remote_ops,
            &planned.plan.changes,
            &planned.plan,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&error, PublishError::Plan(PlanError::Rejected(detail)) if detail.contains("already exists")),
            "the real CatalogWriter rejects a->b while committed b still occupies the name: {error}",
        );

        order_remote_operation_dependencies(&committed, &mut planned.plan).unwrap();
        assert_eq!(planned.plan.remote_ops[0].record.item_id, b.item_id);
        assert_eq!(planned.plan.remote_ops[1].record.item_id, a.item_id);

        // Batch selection must retain the same edge even when the final name
        // claim is the only originally selected record (as a split conflict
        // group can be). The prerequisite joins it instead of being deferred.
        let a_only = planned_round(fixture.workspace, vec![planned.plan.remote_ops[1].clone()]);
        let mut batch = a_only
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap()
            .remove(0);
        keep_conflict_operations_together(&planned.plan, &committed, &mut batch).unwrap();
        let ordered: Vec<ItemId> = batch
            .remote_ops
            .iter()
            .map(|op| op.record.item_id)
            .collect();
        assert_eq!(ordered, vec![b.item_id, a.item_id]);

        let (candidate, _bundle) = build_candidate(
            &context,
            &head,
            &batch.remote_ops,
            &batch.changes,
            &planned.plan,
        )
        .await
        .unwrap();
        assert_eq!(candidate.commit.operation_ids, batch.operation_ids);
        assert_eq!(candidate.commit.changes, batch.changes);
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn first_batch_child_waits_for_deferred_parent_rename() {
        let workspace = WorkspaceId::new();
        let root_id = ItemId::new();
        let parent_id = ItemId::new();
        let child_id = ItemId::new();
        let root = item_record(
            root_id,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let old_parent = item_record(
            parent_id,
            Some(root_id),
            "old-parent",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let rename_revision = OperationId::new();
        let new_parent = item_record(
            parent_id,
            Some(root_id),
            "new-parent",
            ItemKind::Directory,
            None,
            rename_revision,
        );
        let child = item_record(
            child_id,
            Some(parent_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let parent_rename = hfdrive_core::reconcile::RemoteOp {
            record: new_parent.clone(),
            change: format::ChangeKind::Location,
            old_revision: Some(old_parent.item_revision),
        };
        let mut planned = planned_round(workspace, vec![parent_rename, create_op(child.clone())]);
        let action_id = ActionId::new();
        planned.plan.local_actions = vec![hfdrive_core::reconcile::LocalAction {
            action_id,
            item_id: child_id,
            action: hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder,
            expected: None,
            target: Some(item_state(&child)),
            local_alias: None,
        }];

        // The child itself is in the selected first batch, but the parent's
        // final name is not. Its bound new-parent/child.txt path is therefore
        // not yet a committed materialization target.
        let child_only = CatalogView::new(vec![
            item_state(&root),
            item_state(&old_parent),
            item_state(&child),
        ])
        .unwrap();
        assert!(actions_in_committed_namespace(&planned.plan, &child_only).is_empty());

        let with_parent = CatalogView::new(vec![
            item_state(&root),
            item_state(&new_parent),
            item_state(&child),
        ])
        .unwrap();
        let runnable = actions_in_committed_namespace(&planned.plan, &with_parent);
        assert_eq!(runnable.len(), 1);
        assert_eq!(runnable[0].action_id, action_id);
    }

    #[tokio::test]
    async fn peer_committed_child_without_remote_op_keeps_update_through_two_rounds() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let parent = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "a-old",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(parent.item_id),
            "notes.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let peer_commit = CommitId::new();
        let peer_revision = OperationId::new();
        let peer_version = VersionId::new();
        let peer_bytes = b"peer-new";
        let peer_child = ItemRecord {
            content_version_id: Some(peer_version),
            item_revision: peer_revision,
            content_operation: peer_revision,
            ..child.clone()
        };
        let (mut metadata, _catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), parent.clone(), peer_child.clone()],
        )
        .await;
        let version_body = version_content_metadata(fixture.workspace, peer_version, peer_bytes);
        let object_key = format::from_version_bytes(&version_body)
            .unwrap()
            .object_key;
        remote.seed_payload(object_key, peer_bytes);
        for (record, body) in &mut metadata {
            match *record {
                MetadataRecord::Version(version) if version == peer_version => {
                    *body = version_body.clone();
                }
                MetadataRecord::Commit(commit) if commit == peer_commit => {
                    let mut committed = format::from_commit_bytes(body).unwrap();
                    committed.parent_commit_id = Some(initial);
                    committed.operation_ids = vec![peer_revision];
                    committed.changes = vec![format::ItemChange {
                        item_id: child.item_id,
                        change: format::ChangeKind::Content,
                        old_revision: Some(base_revision),
                        new_revision: peer_revision,
                    }];
                    *body = format::to_commit_bytes(&committed).unwrap().into();
                }
                _ => {}
            }
        }
        metadata.push((
            MetadataRecord::Version(child.content_version_id.unwrap()),
            version_content_metadata(
                fixture.workspace,
                child.content_version_id.unwrap(),
                b"old!",
            ),
        ));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, parent.clone(), child.clone()],
        )
        .await
        .unwrap();
        let base_child_state = hfdrive_core::reconcile::ItemState::from_record(
            &child,
            Some(hfdrive_core::storage::Sha256Digest::of(b"old!")),
            Some(4),
        )
        .unwrap();
        fixture
            .account
            .upsert_items(vec![
                plan::target_registry_item(fixture.connection, &item_state(&parent), &[]),
                plan::target_registry_item(fixture.connection, &base_child_state, &[]),
            ])
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();

        // The peer's new child version is already in HEAD and its ordinary
        // object is settled, so there is deliberately no child remote op to
        // pull the parent into the batch. Explorer carries that committed
        // child with the local ancestor move; 1,000 ordinary additions fill
        // the original first batch and the parent move is the 1,001st record.
        let child_path =
            hfdrive_core::storage::OrdinaryPath::new("a-old/notes.txt".to_owned()).unwrap();
        remote.seed("a-old/notes.txt", peer_bytes, Some("2026-12-04T00:00:00Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &child_path,
            binding,
            child.item_id,
            peer_version,
            peer_revision,
        );
        seed_excluded_bulk(&fixture, &remote, format::MAX_COMMIT_OPERATIONS - 1).await;
        std::fs::create_dir(fixture.root.join("a-old")).unwrap();
        std::fs::write(fixture.root.join(rel(&["a-old", "notes.txt"])), b"old!").unwrap();
        std::fs::rename(fixture.root.join("a-old"), fixture.root.join("a-new")).unwrap();
        let original = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join(rel(&["a-new", "notes.txt"])),
        )
        .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                child.item_id,
                original.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let move_operation = OperationId::new();
        let base_json = String::from_utf8(format::to_item_record_bytes(&parent).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            move_operation,
            Some(parent.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Move {
                item_id: *parent.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "a-new".to_owned(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join(rel(&["a-new", "notes.txt"])), original,))
                    .is_none()
            );
        });
        CAPTURED_UPDATE_IDENTITY.with(|identity| assert!(identity.borrow().is_none()));
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let first = run_round(&context, true).await.unwrap();
        assert_eq!(first.committed.len(), 1);
        assert_eq!(first.published_operations, vec![move_operation]);
        assert_eq!(
            first.applied_local_actions, 1,
            "the child update is not filtered out"
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        assert!(
            candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == parent.item_id)
        );
        assert!(
            !candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == child.item_id),
            "the peer's child edit is already committed and has no remote operation",
        );
        let first_namespace = sealed_matches_candidate(&context, &candidates[0]).await;
        assert_eq!(first_namespace.get(parent.item_id).unwrap().name, "a-new");
        let child_version = first_namespace
            .get(child.item_id)
            .unwrap()
            .content_version_id
            .expect("the peer edit has a committed version");
        assert_eq!(child_version, peer_version);
        assert_ne!(child_version, child.content_version_id.unwrap());
        let placeholder = CAPTURED_UPDATE_IDENTITY.with(|identity| {
            identity
                .borrow_mut()
                .take()
                .expect("the placeholder update ran")
        });
        assert_eq!(
            placeholder,
            apply::file_identity(fixture.workspace, child.item_id, child_version),
            "the materialized placeholder names the selected child's committed version",
        );
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );

        // The unchanged old Hub key still awaits manual removal. It is not a
        // second current catalog claim and must not manufacture an old-parent
        // placeholder tree or move the same item IDs back from a-new.
        let second = run_round(&context, true).await.unwrap();
        assert_eq!(second.committed.len(), 1);
        assert_eq!(
            second.applied_local_actions, 0,
            "a pending RenameCleanup creates no local placeholders"
        );
        assert!(!fixture.root.join("a-old").exists());
        assert_eq!(
            remote.bytes_of("a-old/notes.txt").unwrap().as_ref(),
            peer_bytes
        );
        assert_eq!(
            remote.bytes_of("a-new/notes.txt").unwrap().as_ref(),
            peer_bytes
        );
        assert!(
            CREATE_TARGET.with(|expectation| expectation.borrow().is_empty()),
            "no placeholder creation is armed for the old name"
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let final_namespace = sealed_matches_candidate(&context, &candidates[1]).await;
        assert!(
            final_namespace.iter().all(|item| item.name != "a-old"),
            "the cleanup-only old directory never reenters the catalog"
        );
        assert_eq!(final_namespace.get(parent.item_id).unwrap().name, "a-new");
        assert_eq!(
            final_namespace.get(child.item_id).unwrap().parent_id,
            Some(parent.item_id)
        );
        assert_eq!(
            final_namespace
                .get(child.item_id)
                .unwrap()
                .content_version_id,
            Some(child_version),
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        let update = actions
            .iter()
            .find(|action| {
                action.item_id == Some(child.item_id)
                    && action.kind == StateActionKind::UpdatePlaceholder
            })
            .expect("the child update remains journaled as applied");
        assert_eq!(update.state, LocalActionState::Applied);
        assert_eq!(update.new_version, Some(child_version));
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, child.item_id)
                .await
                .unwrap()
                .unwrap()
                .content_version_id,
            Some(child_version),
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn hub_removal_and_later_recreation_preserve_distinct_old_and_new_items() {
        let fixture = connection_fixture().await;
        let remote = Arc::new(MemoryRemote::new(16, 4));
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old.txt",
            ItemKind::File,
            Some(version),
            base_revision,
        );
        let bytes = b"rename bytes";
        let (mut metadata, _, mut head) =
            committed_catalog(fixture.workspace, initial, &[root.clone(), file.clone()]).await;
        let version_body = version_content_metadata(fixture.workspace, version, bytes);
        let object_key = format::from_version_bytes(&version_body)
            .unwrap()
            .object_key;
        for (record, body) in &mut metadata {
            if *record == MetadataRecord::Version(version) {
                *body = version_body.clone();
            }
        }
        remote.seed_payload(object_key, bytes);
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        let old_path = hfdrive_core::storage::OrdinaryPath::new("old.txt".to_owned()).unwrap();
        remote.seed("old.txt", bytes, Some("2026-12-04T00:00:00Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(&old_path, binding, file.item_id, version, base_revision);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, file.clone()],
        )
        .await
        .unwrap();
        let base_state = hfdrive_core::reconcile::ItemState::from_record(
            &file,
            Some(hfdrive_core::storage::Sha256Digest::of(bytes)),
            Some(bytes.len() as u64),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &base_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("old.txt"), bytes).unwrap();
        std::fs::rename(fixture.root.join("old.txt"), fixture.root.join("new.txt")).unwrap();
        let live =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("new.txt"))
                .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                file.item_id,
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let move_operation = OperationId::new();
        let base_json = String::from_utf8(format::to_item_record_bytes(&file).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            move_operation,
            Some(file.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Move {
                item_id: *file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "new.txt".to_owned(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, remote.as_ref(), &scheduler, &cancel, &echo);
        BEFORE_ORDINARY_PUBLICATION.with(|slot| {
            let remote = Arc::clone(&remote);
            assert!(
                slot.borrow_mut()
                    .replace(Box::new(move || remote.direct_delete("old.txt")))
                    .is_none()
            );
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        let first = run_round(&context, true).await.unwrap();
        assert_eq!(first.committed.len(), 1);
        assert!(remote.bytes_of("old.txt").is_none());
        assert_eq!(remote.bytes_of("new.txt").unwrap().as_ref(), bytes);
        assert_eq!(std::fs::read(fixture.root.join("new.txt")).unwrap(), bytes);
        assert_eq!(remote.published_candidates().len(), 1);

        // The old agreement still says Present because cleanup observed the
        // racing removal and returned without installing a transition. Later
        // rounds must not use that history alone to recreate the old name.
        for _ in 0..2 {
            remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
            let later = run_round(&context, true).await.unwrap();
            assert!(later.committed.is_empty());
            assert!(!fixture.root.join("old.txt").exists());
            assert!(remote.bytes_of("old.txt").is_none());
            assert_eq!(remote.bytes_of("new.txt").unwrap().as_ref(), bytes);
            assert_eq!(remote.published_candidates().len(), 1);
            let registry = fixture
                .account
                .item(fixture.connection, file.item_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(registry.name, "new.txt");
        }

        // A later Hub upload at the old name is a new ordinary object, not the
        // stale Present agreement's original item. Same-length replacement
        // bytes ensure adoption cannot settle on size alone.
        let recreated = b"hubbed bytes";
        assert_eq!(recreated.len(), bytes.len());
        remote.seed("old.txt", recreated, Some("2026-12-04T00:00:02Z"));
        CREATE_TARGET.with(|expectation| {
            expectation.borrow_mut().push(ExpectedCreation {
                base: fixture.root.clone(),
                workspace: fixture.workspace,
                size: recreated.len() as u64,
                directory: false,
                identity: None,
            });
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        let adopted = run_round(&context, true).await.unwrap();
        assert_eq!(adopted.committed.len(), 1);
        assert_eq!(remote.bytes_of("old.txt").unwrap().as_ref(), recreated);
        assert_eq!(remote.bytes_of("new.txt").unwrap().as_ref(), bytes);
        assert_eq!(std::fs::read(fixture.root.join("new.txt")).unwrap(), bytes);
        assert!(fixture.root.join("old.txt").exists());
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let final_namespace = sealed_matches_candidate(&context, &candidates[1]).await;
        let old = final_namespace
            .iter()
            .find(|state| !state.deleted && state.name == "old.txt")
            .expect("the recreated Hub object has its own catalog item");
        let new = final_namespace.get(file.item_id).unwrap();
        assert_eq!(new.name, "new.txt");
        assert_ne!(old.item_id, new.item_id);
        assert_eq!(
            old.content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(recreated))
        );
        assert_eq!(
            new.content_sha256,
            Some(hfdrive_core::storage::Sha256Digest::of(bytes))
        );
        assert_ne!(old.content_version_id, new.content_version_id);
        let created = CREATED_PLACEHOLDERS.with(|created| {
            created
                .borrow_mut()
                .pop()
                .expect("the adopted old-name placeholder was created")
        });
        assert_eq!(created.0, "old.txt");
        assert_eq!(
            created.1,
            apply::file_identity(
                fixture.workspace,
                old.item_id,
                old.content_version_id.unwrap()
            )
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn excess_peer_edited_moves_retain_deferred_content_base() {
        let fixture = connection_fixture().await;
        let initial = CommitId::new();
        let candidate_commit = CommitId::new();
        let base_revision = OperationId::new();
        let peer_revision = OperationId::new();
        let old_version = VersionId::new();
        let peer_version = VersionId::new();
        let old_bytes = b"old!";
        let peer_bytes = b"new!";
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let count = format::MAX_COMMIT_OPERATIONS + 1;
        let mut base_records = vec![root.clone()];
        let mut peer_records = vec![root.clone()];
        let mut moves = Vec::with_capacity(count);
        for index in 0..count {
            let old_name = format!("old-{index:04}.txt");
            let new_name = format!("new-{index:04}.txt");
            let file = item_record(
                ItemId::new(),
                Some(fixture.root_item),
                &old_name,
                ItemKind::File,
                Some(old_version),
                base_revision,
            );
            let peer = ItemRecord {
                content_version_id: Some(peer_version),
                item_revision: peer_revision,
                content_operation: peer_revision,
                ..file.clone()
            };
            moves.push((file.item_id, OperationId::new(), new_name));
            base_records.push(file);
            peer_records.push(peer);
        }
        let state = |record: &ItemRecord| {
            let (bytes, version) = if record.content_version_id == Some(old_version) {
                (&old_bytes[..], old_version)
            } else {
                (&peer_bytes[..], peer_version)
            };
            if record.kind == ItemKind::Directory {
                item_state(record)
            } else {
                assert_eq!(record.content_version_id, Some(version));
                hfdrive_core::reconcile::ItemState::from_record(
                    record,
                    Some(hfdrive_core::storage::Sha256Digest::of(bytes)),
                    Some(bytes.len() as u64),
                )
                .unwrap()
            }
        };
        let base = Arc::new(CatalogView::new(base_records.iter().map(&state).collect()).unwrap());
        let remote = Arc::new(CatalogView::new(peer_records.iter().map(&state).collect()).unwrap());
        let intents: Vec<hfdrive_core::reconcile::LocalIntent> = moves
            .iter()
            .map(
                |(item, operation, name)| hfdrive_core::reconcile::LocalIntent {
                    operation_id: *operation,
                    item_id: *item,
                    origin: hfdrive_core::reconcile::LocalOrigin::LocalEdit,
                    observed_generation: 1,
                    change: hfdrive_core::reconcile::LocalChange::Move {
                        parent_id: fixture.root_item,
                        name: name.clone(),
                    },
                },
            )
            .collect();
        let sources = PlanSources {
            base,
            remote,
            intents,
        };
        let mut planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert_eq!(planned.plan.remote_ops.len(), count);
        let mut batches = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap();
        assert!(batches.len() > 1);
        let mut batch = batches.remove(0);
        keep_conflict_operations_together(&planned.plan, &sources.remote, &mut batch).unwrap();
        assert!(batch.remote_ops.len() < count);
        let selected =
            ordinary_work::apply_ops(&sources.remote, &batch.remote_ops, &planned.plan.versions)
                .unwrap();
        let runnable = actions_in_committed_namespace(&planned.plan, &selected);
        retain_deferred_peer_bases(&mut planned, &runnable, &sources.base, &sources.remote);
        assert!(!planned.retain_base.is_empty());

        record_common_bases(&fixture.account, fixture.connection, initial, &base_records)
            .await
            .unwrap();
        fixture
            .account
            .upsert_items(
                base_records
                    .iter()
                    .filter(|record| record.parent_id.is_some())
                    .map(|record| {
                        plan::target_registry_item(fixture.connection, &state(record), &[])
                    })
                    .collect(),
            )
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();
        let remote_boundary = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote_boundary, &scheduler, &cancel, &echo);
        advance_base(
            &context,
            candidate_commit,
            &batch.remote_ops,
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();

        let sealed_rows = fixture
            .account
            .list_common_bases(fixture.connection, candidate_commit)
            .await
            .unwrap();
        let sealed: HashMap<ItemId, ItemRecord> = sealed_rows
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                (record.item_id, record)
            })
            .collect();
        for item in &planned.retain_base {
            let record = &sealed[item];
            assert_eq!(record.content_version_id, Some(old_version));
            assert!(record.name.starts_with("old-"));
        }
        let sealed_base =
            Arc::new(CatalogView::new(sealed.values().map(&state).collect()).unwrap());
        let batch_items: HashSet<ItemId> = batch
            .remote_ops
            .iter()
            .map(|op| op.record.item_id)
            .collect();
        let remaining: Vec<hfdrive_core::reconcile::LocalIntent> = sources
            .intents
            .iter()
            .filter(|intent| !batch_items.contains(&intent.item_id))
            .cloned()
            .collect();
        let next_sources = PlanSources {
            base: sealed_base,
            remote: Arc::new(selected),
            intents: remaining,
        };
        let next = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &next_sources,
        )
        .await
        .unwrap();
        for item in planned.retain_base {
            assert!(
                next.plan.local_actions.iter().any(|action| {
                    action.item_id == item
                        && action
                            .target
                            .as_ref()
                            .is_some_and(|target| target.content_version_id == Some(peer_version))
                }),
                "the deferred peer content still produces its local update"
            );
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn peer_edit_and_file_move_keep_update_through_two_batches() {
        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let initial = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "x.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let peer_commit = CommitId::new();
        let peer_revision = OperationId::new();
        let peer_version = VersionId::new();
        let peer_bytes = b"peer-new";
        let peer_child = ItemRecord {
            content_version_id: Some(peer_version),
            item_revision: peer_revision,
            content_operation: peer_revision,
            ..child.clone()
        };
        let (mut metadata, _catalog_root, mut head) = committed_catalog(
            fixture.workspace,
            peer_commit,
            &[root.clone(), peer_child.clone()],
        )
        .await;
        let version_body = version_content_metadata(fixture.workspace, peer_version, peer_bytes);
        let object_key = format::from_version_bytes(&version_body)
            .unwrap()
            .object_key;
        remote.seed_payload(object_key, peer_bytes);
        for (record, body) in &mut metadata {
            match *record {
                MetadataRecord::Version(version) if version == peer_version => {
                    *body = version_body.clone();
                }
                MetadataRecord::Commit(commit) if commit == peer_commit => {
                    let mut committed = format::from_commit_bytes(body).unwrap();
                    committed.parent_commit_id = Some(initial);
                    committed.operation_ids = vec![peer_revision];
                    committed.changes = vec![format::ItemChange {
                        item_id: child.item_id,
                        change: format::ChangeKind::Content,
                        old_revision: Some(base_revision),
                        new_revision: peer_revision,
                    }];
                    *body = format::to_commit_bytes(&committed).unwrap().into();
                }
                _ => {}
            }
        }
        metadata.push((
            MetadataRecord::Version(child.content_version_id.unwrap()),
            version_content_metadata(
                fixture.workspace,
                child.content_version_id.unwrap(),
                b"old!",
            ),
        ));
        head.etag = Some(hfdrive_publication::OpaqueEtag::new("\"head-1\"".to_owned()).unwrap());
        remote.serve_catalog(head, metadata);
        record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root, child.clone()],
        )
        .await
        .unwrap();
        let base_child_state = hfdrive_core::reconcile::ItemState::from_record(
            &child,
            Some(hfdrive_core::storage::Sha256Digest::of(b"old!")),
            Some(4),
        )
        .unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &base_child_state,
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(initial))
            .await
            .unwrap();

        // The peer's new version is already committed at x.txt. Explorer's
        // own x.txt -> y.txt move is the only child catalog operation, behind
        // enough excluded ordinary additions to fill the original first batch.
        let child_path = hfdrive_core::storage::OrdinaryPath::new("x.txt".to_owned()).unwrap();
        remote.seed("x.txt", peer_bytes, Some("2026-12-04T00:00:00Z"));
        let stored_connection = fixture
            .account
            .get_connection(fixture.connection)
            .await
            .unwrap()
            .unwrap();
        let binding = ordinary_agreement::binding(
            stored_connection.binding.bucket.owner_id,
            stored_connection.binding.bucket.bucket_id,
            fixture.workspace,
            fixture.root_item,
        );
        remote.seed_present_agreement(
            &child_path,
            binding,
            child.item_id,
            peer_version,
            peer_revision,
        );
        seed_excluded_bulk(&fixture, &remote, format::MAX_COMMIT_OPERATIONS - 1).await;
        std::fs::write(fixture.root.join("x.txt"), b"old!").unwrap();
        std::fs::rename(fixture.root.join("x.txt"), fixture.root.join("y.txt")).unwrap();
        let original =
            hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join("y.txt"))
                .unwrap();
        fixture
            .account
            .bump_observation(
                fixture.connection,
                child.item_id,
                original.usn.and_then(|usn| u64::try_from(usn).ok()),
            )
            .await
            .unwrap();
        let move_operation = OperationId::new();
        let base_json = String::from_utf8(format::to_item_record_bytes(&child).unwrap()).unwrap();
        let entry = intent_entry(
            fixture.connection,
            move_operation,
            Some(child.item_id),
            Some(initial),
            Some(base_json),
            1,
            &SyncIntent::Move {
                item_id: *child.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "y.txt".to_owned(),
            },
        )
        .unwrap();
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        UPDATE_CAPTURE_TARGET.with(|target| {
            assert!(
                target
                    .borrow_mut()
                    .replace((fixture.root.join("y.txt"), original))
                    .is_none()
            );
        });
        CAPTURED_UPDATE_IDENTITY.with(|identity| assert!(identity.borrow().is_none()));
        UPDATE_CAPTURE_BYTES.with(|bytes| {
            assert!(bytes.borrow_mut().replace(peer_bytes.to_vec()).is_none());
        });
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);
        remote.script_publication(hfdrive_publication::PublishOutcome::Committed);

        let first = run_round(&context, true).await.unwrap();
        assert_eq!(first.committed.len(), 1);
        assert_eq!(first.published_operations, vec![move_operation]);
        assert_eq!(
            first.applied_local_actions, 1,
            "the child's own location operation keeps its peer update runnable"
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 1);
        assert!(
            candidates[0]
                .commit
                .changes
                .iter()
                .any(|change| change.item_id == child.item_id),
            "the file move is selected before unrelated batch filler"
        );
        let first_namespace = sealed_matches_candidate(&context, &candidates[0]).await;
        let first_child = first_namespace.get(child.item_id).unwrap();
        assert_eq!(first_child.name, "y.txt");
        assert_eq!(first_child.content_version_id, Some(peer_version));
        let placeholder = CAPTURED_UPDATE_IDENTITY.with(|identity| {
            identity
                .borrow_mut()
                .take()
                .expect("the peer placeholder update ran at y.txt")
        });
        assert_eq!(
            placeholder,
            apply::file_identity(fixture.workspace, child.item_id, peer_version)
        );
        assert_eq!(remote.bytes_of("y.txt").unwrap().as_ref(), peer_bytes);
        assert_eq!(
            std::fs::read(fixture.root.join("y.txt")).unwrap(),
            peer_bytes
        );
        assert!(UPDATE_CAPTURE_BYTES.with(|bytes| bytes.borrow().is_none()));
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );

        // Batch two must neither lose the already-applied peer version nor
        // synthesize x.txt again while its old Hub key awaits manual removal.
        let second = run_round(&context, true).await.unwrap();
        assert_eq!(second.committed.len(), 1);
        assert_eq!(second.applied_local_actions, 0);
        assert!(!fixture.root.join("x.txt").exists());
        assert_eq!(remote.bytes_of("x.txt").unwrap().as_ref(), peer_bytes);
        assert_eq!(remote.bytes_of("y.txt").unwrap().as_ref(), peer_bytes);
        assert_eq!(
            std::fs::read(fixture.root.join("y.txt")).unwrap(),
            peer_bytes
        );
        let candidates = remote.published_candidates();
        assert_eq!(candidates.len(), 2);
        let final_namespace = sealed_matches_candidate(&context, &candidates[1]).await;
        assert!(
            final_namespace.iter().all(|item| item.name != "x.txt"),
            "the cleanup-only old key never reenters the catalog"
        );
        let final_child = final_namespace.get(child.item_id).unwrap();
        assert_eq!(final_child.name, "y.txt");
        assert_eq!(final_child.content_version_id, Some(peer_version));
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        let update = actions
            .iter()
            .find(|action| {
                action.item_id == Some(child.item_id)
                    && action.kind == StateActionKind::UpdatePlaceholder
            })
            .expect("the peer update remains journaled as applied");
        assert_eq!(update.state, LocalActionState::Applied);
        assert_eq!(update.new_version, Some(peer_version));
        assert_eq!(
            update.target_path.as_deref(),
            Some(std::path::Path::new("y.txt"))
        );
        let registry = fixture
            .account
            .item(fixture.connection, child.item_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry.name, "y.txt");
        assert_eq!(registry.content_version_id, Some(peer_version));
        fixture.state.close().await.unwrap();
    }

    // -- K01: the base advances by the committed batch only ----------------

    /// Two commit batches with the second blocked: the first batch's
    /// publication is never touched by the later batch's blocked key, the
    /// first batch still commits, and its sealed base is compared with its
    /// actual catalog — the complete planning overlay (and the blocked later
    /// batch) never enters it.
    #[tokio::test]
    async fn blocked_later_batch_never_blocks_or_seals_the_first_batch() {
        use hfdrive_core::reconcile::{CatalogView, PlannedVersion};

        let fixture = connection_fixture().await;
        let remote = MemoryRemote::new(16, 4);
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let committed = CatalogView::new(vec![item_state(&root)]).unwrap();
        let one = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "one.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let two = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "two.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        let (one_object, one_capture) = staged_object(&fixture, b"one content");
        let (two_object, two_capture) = staged_object(&fixture, b"two content");
        let mut planned = planned_round(
            fixture.workspace,
            vec![create_op(one.clone()), create_op(two.clone())],
        );
        planned.plan.versions = vec![
            PlannedVersion {
                version_id: one.content_version_id.unwrap(),
                object: one_object,
                display: DisplayMetadata {
                    name: "one.txt".to_owned(),
                    modified_at: "2026-12-03T00:00:00Z".to_owned(),
                },
            },
            PlannedVersion {
                version_id: two.content_version_id.unwrap(),
                object: two_object,
                display: DisplayMetadata {
                    name: "two.txt".to_owned(),
                    modified_at: "2026-12-03T00:00:00Z".to_owned(),
                },
            },
        ];
        // The complete plan is two commit batches (the bound is narrowed to
        // keep this focused); the round publishes the selected first batch
        // only and the later batch re-plans afterwards.
        let mut batches = planned.plan.commit_batches(1, 1).unwrap();
        assert_eq!(batches.len(), 2, "the plan is two commit batches");
        let batch_two = batches.pop().unwrap();
        let batch_one = batches.pop().unwrap();

        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ordinary_ctx = ordinary_work::OrdinaryContext {
            state: &fixture.account,
            remote: &remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item: fixture.root_item,
            binding: ordinary_agreement::binding(
                hfdrive_core::storage::OwnerId::new("test-owner".to_owned()).unwrap(),
                hfdrive_core::storage::BucketId::new("test-bucket".to_owned()).unwrap(),
                fixture.workspace,
                fixture.root_item,
            ),
            staging_dir: fixture.directory.path(),
            scheduler: &scheduler,
            writable: true,
            cancel: &cancel,
        };
        let captured = {
            let mut captured = BTreeMap::new();
            captured.insert(one_capture.upload_id, one_capture);
            captured.insert(two_capture.upload_id, two_capture);
            captured
        };

        // The first batch's key lands; the later batch's key is never
        // attempted in the first batch's publication and cannot block it.
        let first = ordinary_work::publish_ordinary(
            &ordinary_ctx,
            &committed,
            &batch_one.remote_ops,
            &planned.plan.versions,
            &ordinary_work::OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();
        assert_eq!(first.written, 1);
        assert_eq!(first.unlanded, 0);
        assert_eq!(
            remote.bytes_of("one.txt").unwrap().to_vec(),
            b"one content".to_vec()
        );
        assert!(
            remote.bytes_of("two.txt").is_none(),
            "the later batch's key is never attempted by the first batch's publication"
        );

        // The second batch is blocked: a Hub upload claimed its destination
        // between planning and publication. Both versions survive.
        remote.seed("two.txt", b"hub bytes", None);
        let second = ordinary_work::publish_ordinary(
            &ordinary_ctx,
            &committed,
            &batch_two.remote_ops,
            &planned.plan.versions,
            &ordinary_work::OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();
        assert_eq!(second.written, 0);
        assert_eq!(second.unlanded, 1, "the later batch is blocked");
        assert_eq!(second.conflicts.len(), 1);
        assert_eq!(second.conflicts[0].key, "two.txt");
        assert_eq!(
            remote.bytes_of("two.txt").unwrap().to_vec(),
            b"hub bytes".to_vec(),
            "both versions survive"
        );

        // The first batch still commits and seals exactly its actual
        // catalog: the committed view plus its own operations, compared item
        // for item — never the complete planning overlay, never the blocked
        // later batch.
        let old_head = CommitId::new();
        let head = RemoteHead {
            head: head_record(fixture.workspace, fixture.root_item, old_head),
            etag: None,
        };
        let context = RoundContext {
            state: &fixture.account,
            remote: &remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: DeviceId::new(),
            mode: ReconcileMode::Writable,
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            recovery_dir: fixture.directory.path(),
            scheduler: &scheduler,
            echo: &echo,
            plan_cache: &fixture.plan_cache,
            cancel: &cancel,
        };
        let commit_one = CommitId::new();
        let mut outcome = RoundOutcome::default();
        finish_commit(
            &context,
            &[],
            &planned,
            &committed,
            &head,
            &batch_one,
            commit_one,
            &mut outcome,
        )
        .await
        .unwrap();
        assert_eq!(outcome.committed, vec![commit_one]);

        let actual =
            ordinary_work::apply_ops(&committed, &batch_one.remote_ops, &planned.plan.versions)
                .unwrap();
        let actual: std::collections::BTreeSet<ItemId> =
            actual.iter().map(|state| state.item_id).collect();
        let sealed: std::collections::BTreeSet<ItemId> = fixture
            .account
            .list_common_bases(fixture.connection, commit_one)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                format::from_item_record_bytes(row.item_json.as_bytes())
                    .unwrap()
                    .item_id
            })
            .collect();
        assert_eq!(
            sealed, actual,
            "the first sealed base is exactly the first batch's actual catalog"
        );
        assert!(sealed.contains(&one.item_id));
        assert!(
            !sealed.contains(&two.item_id),
            "a blocked later batch is never sealed into the first base"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn later_batch_operations_never_enter_the_committed_base() {
        use hfdrive_core::reconcile::CatalogView;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let dir = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "alpha",
            ItemKind::Directory,
            None,
            revision,
        );
        let first = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "beta.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let second = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "gamma.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            remote: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            intents: Vec::new(),
        };
        let planned = planned_round(
            fixture.workspace,
            vec![
                create_op(dir.clone()),
                create_op(first.clone()),
                create_op(second.clone()),
            ],
        );
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let commit = CommitId::new();
        // Only the first operation committed in this batch; the other two
        // belong to later batches and re-plan afterwards.
        advance_base(
            &ctx,
            commit,
            &planned.plan.remote_ops[..1],
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        let rows = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        let sealed: HashMap<ItemId, String> = rows
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                (record.item_id, record.name)
            })
            .collect();
        assert_eq!(
            sealed.len(),
            2,
            "only the root and the committed operation belong to this base"
        );
        assert_eq!(sealed.get(&fixture.root_item).map(String::as_str), Some(""));
        assert_eq!(sealed.get(&dir.item_id).map(String::as_str), Some("alpha"));
        assert!(
            !sealed.contains_key(&first.item_id),
            "a later batch's operation must not enter this base"
        );
        assert!(
            !sealed.contains_key(&second.item_id),
            "a later batch's operation must not enter this base"
        );
        // The durable registry mirrors exactly the committed records.
        assert!(
            fixture
                .account
                .item(fixture.connection, dir.item_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            fixture
                .account
                .item(fixture.connection, first.item_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            fixture
                .account
                .item(fixture.connection, second.item_id)
                .await
                .unwrap()
                .is_none()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn more_than_a_commit_bound_of_operations_cannot_enter_one_base() {
        use hfdrive_core::reconcile::CatalogView;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let mut records = vec![root];
        for index in 0..(format::MAX_COMMIT_OPERATIONS + 1) {
            records.push(item_record(
                ItemId::new(),
                Some(fixture.root_item),
                &format!("file-{index:04}"),
                ItemKind::File,
                Some(VersionId::new()),
                OperationId::new(),
            ));
        }
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&records[0])]).unwrap()),
            remote: Arc::new(CatalogView::new(vec![item_state(&records[0])]).unwrap()),
            intents: Vec::new(),
        };
        let planned = planned_round(
            fixture.workspace,
            records[1..].iter().cloned().map(create_op).collect(),
        );
        let batches = planned
            .plan
            .commit_batches(format::MAX_COMMIT_OPERATIONS, format::MAX_COMMIT_OPERATIONS)
            .unwrap();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].remote_ops.len(), format::MAX_COMMIT_OPERATIONS);
        assert_eq!(batches[1].remote_ops.len(), 1);
        let last = batches[1].remote_ops[0].record.item_id;

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let first_commit = CommitId::new();
        advance_base(
            &ctx,
            first_commit,
            &batches[0].remote_ops,
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        let rows = fixture
            .account
            .list_common_bases(fixture.connection, first_commit)
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            format::MAX_COMMIT_OPERATIONS + 1,
            "the earlier base holds the root plus exactly the committed batch"
        );
        assert!(
            fixture
                .account
                .get_common_base(fixture.connection, last, first_commit)
                .await
                .unwrap()
                .is_none(),
            "the 1001st operation must not enter the earlier base"
        );
        // The later batch's single operation lands only in its own later base.
        let second_commit = CommitId::new();
        advance_base(
            &ctx,
            second_commit,
            &batches[1].remote_ops,
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        assert!(
            fixture
                .account
                .get_common_base(fixture.connection, last, second_commit)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, second_commit)
                .await
                .unwrap()
                .len(),
            2
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_remote_only_round_seals_the_complete_remote_view() {
        use hfdrive_core::reconcile::CatalogView;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let remote_only = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "remote-only.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), item_state(&remote_only)]).unwrap(),
            ),
            intents: Vec::new(),
        };
        // The plan is empty of remote ops: the round published nothing.
        let planned = planned_round(fixture.workspace, Vec::new());
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let head_commit = CommitId::new();
        advance_base(&ctx, head_commit, &[], &planned, &sources.remote)
            .await
            .unwrap();
        let rows = fixture
            .account
            .list_common_bases(fixture.connection, head_commit)
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            2,
            "the remote-only base is the complete remote view"
        );
        assert!(
            fixture
                .account
                .get_common_base(fixture.connection, remote_only.item_id, head_commit)
                .await
                .unwrap()
                .is_some()
        );
        fixture.state.close().await.unwrap();
    }

    // -- K07/G13: one batch command refreshes the whole registry ----------

    /// The registry refresh is one transaction over the complete post-round
    /// namespace: a mid-batch failure leaves no partial write, an identical
    /// replay rewrites nothing, and a later batch's operation never enters an
    /// earlier base.
    #[tokio::test]
    async fn registry_refresh_is_one_transaction_and_skips_identical_rows() {
        use hfdrive_core::reconcile::CatalogView;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let committed = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "committed.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let later = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "later-batch.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            remote: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            intents: Vec::new(),
        };
        let planned = planned_round(
            fixture.workspace,
            vec![create_op(committed.clone()), create_op(later.clone())],
        );
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let commit = CommitId::new();
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();

        // A failure at the second row of the registry batch rolls the whole
        // registry batch back: one transaction, one durable step. Per-row
        // upserts would leave the first row behind, so a partial registry
        // refresh is impossible.
        let root_before = fixture
            .account
            .item(fixture.connection, fixture.root_item)
            .await
            .unwrap();
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch(&format!(
                "CREATE TRIGGER abort_second_item BEFORE INSERT ON items
                   WHEN NEW.item_id = X'{:032x}'
                   BEGIN SELECT RAISE(ABORT, 'injected batch failure'); END;",
                committed.item_id.as_uuid().as_u128()
            ))
            .unwrap();
        }
        assert!(matches!(
            advance_base(
                &ctx,
                commit,
                &planned.plan.remote_ops[..1],
                &planned,
                &sources.remote
            )
            .await,
            Err(PublishError::State(_))
        ));
        assert!(
            fixture
                .account
                .item(fixture.connection, committed.item_id)
                .await
                .unwrap()
                .is_none(),
            "an aborted registry batch leaves no partial write behind"
        );
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, fixture.root_item)
                .await
                .unwrap(),
            root_before,
            "the row written earlier in the same batch is rolled back with it"
        );
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch("DROP TRIGGER abort_second_item").unwrap();
        }

        // The retry lands the complete committed namespace in both stores.
        advance_base(
            &ctx,
            commit,
            &planned.plan.remote_ops[..1],
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        let rows = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            2,
            "the root and the committed operation belong to this base"
        );
        assert!(!rows.iter().any(|row| row.item_id == later.item_id));
        assert!(
            fixture
                .account
                .item(fixture.connection, committed.item_id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            fixture
                .account
                .item(fixture.connection, later.item_id)
                .await
                .unwrap()
                .is_none(),
            "a later batch's operation must not enter this base"
        );

        // An identical replay rewrites nothing: a trigger aborting any UPDATE
        // of the table stays silent only if the batch truly writes no row.
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch(
                "CREATE TRIGGER refuse_item_rewrite BEFORE UPDATE ON items
                 BEGIN SELECT RAISE(ABORT, 'identical row rewritten'); END;",
            )
            .unwrap();
        }
        advance_base(
            &ctx,
            commit,
            &planned.plan.remote_ops[..1],
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch("DROP TRIGGER refuse_item_rewrite")
                .unwrap();
        }

        // A genuinely changed row *is* written, and the change rolls back with
        // its batch if the write is refused.
        let mut renamed = committed.clone();
        renamed.name = "renamed.bin".to_owned();
        let renamed_plan = planned_round(fixture.workspace, vec![create_op(renamed)]);
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch(
                "CREATE TRIGGER refuse_item_rewrite BEFORE UPDATE ON items
                 BEGIN SELECT RAISE(ABORT, 'identical row rewritten'); END;",
            )
            .unwrap();
        }
        assert!(matches!(
            advance_base(
                &ctx,
                commit,
                &renamed_plan.plan.remote_ops,
                &renamed_plan,
                &sources.remote
            )
            .await,
            Err(PublishError::State(_))
        ));
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, committed.item_id)
                .await
                .unwrap()
                .unwrap()
                .name,
            "committed.bin",
            "the aborted change is rolled back"
        );
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute_batch("DROP TRIGGER refuse_item_rewrite")
                .unwrap();
        }
        advance_base(
            &ctx,
            commit,
            &renamed_plan.plan.remote_ops,
            &renamed_plan,
            &sources.remote,
        )
        .await
        .unwrap();
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, committed.item_id)
                .await
                .unwrap()
                .unwrap()
                .name,
            "renamed.bin",
            "the changed row is persisted once the guard is gone"
        );

        // The later batch's operation lands only in its own later base, and
        // the earlier base keeps every row it sealed.
        let later_commit = CommitId::new();
        advance_base(
            &ctx,
            later_commit,
            &planned.plan.remote_ops[1..],
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();
        assert!(
            fixture
                .account
                .item(fixture.connection, later.item_id)
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap()
                .len(),
            2,
            "the earlier sealed namespace is untouched"
        );
        fixture.state.close().await.unwrap();
    }

    /// A bound version's digest/size/modification metadata reaches the
    /// registry row of the record that names it, and only that row.
    #[tokio::test]
    async fn registry_refresh_binds_the_planned_version_metadata() {
        use hfdrive_core::ids::UploadId;
        use hfdrive_core::reconcile::CatalogView;
        use hfdrive_core::storage::{PayloadKey, Sha256Digest, XetFileId};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let version = VersionId::new();
        let file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "bound.bin",
            ItemKind::File,
            Some(version),
            revision,
        );
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            remote: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            intents: Vec::new(),
        };
        let digest = Sha256Digest::of(b"bound payload");
        let object = ObjectRef {
            key: PayloadKey::new(UploadId::new()),
            xet_file_id: XetFileId::new(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
            )
            .unwrap(),
            size: 13,
            sha256: digest,
        };
        let mut planned = planned_round(fixture.workspace, vec![create_op(file.clone())]);
        planned
            .plan
            .versions
            .push(hfdrive_core::reconcile::PlannedVersion {
                version_id: version,
                object,
                display: format::DisplayMetadata {
                    name: "bound.bin".to_owned(),
                    modified_at: "2026-11-17T00:00:00Z".to_owned(),
                },
            });
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        advance_base(
            &ctx,
            CommitId::new(),
            &planned.plan.remote_ops,
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();

        let bound = fixture
            .account
            .item(fixture.connection, file.item_id)
            .await
            .unwrap()
            .unwrap();
        let (stored_digest, stored_size) = registry_digest(&bound);
        assert_eq!(stored_digest, Some(digest));
        assert_eq!(stored_size, Some(13));
        assert_eq!(
            bound
                .metadata_json
                .get("modified_at")
                .and_then(|v| v.as_str()),
            Some("2026-11-17T00:00:00Z")
        );
        // The directory record has no content version, so it carries no digest.
        let root_row = fixture
            .account
            .item(fixture.connection, fixture.root_item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registry_digest(&root_row), (None, None));
        fixture.state.close().await.unwrap();
    }

    /// G04: a base advance never erases a remote version's digest, size or
    /// display metadata. Planned version metadata wins for newly published
    /// content; a remote-only or unchanged version keeps the content facts the
    /// remote view proved and the `modified_at` the registry already bound to
    /// that exact version. A known remote file is never re-defaulted to an
    /// unknown zero-length payload.
    #[tokio::test]
    async fn base_advance_preserves_nonempty_remote_version_metadata() {
        use hfdrive_core::ids::UploadId;
        use hfdrive_core::reconcile::{CatalogView, ItemState};
        use hfdrive_core::storage::{PayloadKey, Sha256Digest, XetFileId};
        let modified_at = |row: &hfdrive_state::ItemRecord| {
            row.metadata_json
                .get("modified_at")
                .and_then(|value| value.as_str())
                .map(str::to_owned)
        };
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );

        // A nonempty remote-only file: the round published nothing for it.
        let remote_file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "remote.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let remote_digest = Sha256Digest::of(b"remote payload bytes");
        let remote_size = 20u64;

        // A locally published file: its committed record names a fresh
        // version, and the planned version metadata must replace the stale
        // facts of the version it supersedes.
        let published_item = ItemId::new();
        let old_version = VersionId::new();
        let published_old = item_record(
            published_item,
            Some(fixture.root_item),
            "published.bin",
            ItemKind::File,
            Some(old_version),
            revision,
        );
        let new_version = VersionId::new();
        let published_new = item_record(
            published_item,
            Some(fixture.root_item),
            "published.bin",
            ItemKind::File,
            Some(new_version),
            OperationId::new(),
        );
        // A second committed operation belonging to a later batch.
        let later = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "later.bin",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let new_digest = Sha256Digest::of(b"fresh payload");
        let new_size = 13u64;

        let root_state = ItemState::from_record(&root, None, None).unwrap();
        let remote_state =
            ItemState::from_record(&remote_file, Some(remote_digest), Some(remote_size)).unwrap();
        let old_state =
            ItemState::from_record(&published_old, Some(Sha256Digest::of(b"stale")), Some(1))
                .unwrap();
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![root_state.clone()]).unwrap()),
            remote: Arc::new(
                CatalogView::new(vec![root_state.clone(), remote_state.clone(), old_state])
                    .unwrap(),
            ),
            intents: Vec::new(),
        };
        let object = ObjectRef {
            key: PayloadKey::new(UploadId::new()),
            xet_file_id: XetFileId::new(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
            )
            .unwrap(),
            size: new_size,
            sha256: new_digest,
        };
        let mut planned = planned_round(
            fixture.workspace,
            vec![
                hfdrive_core::reconcile::RemoteOp {
                    record: published_new.clone(),
                    change: format::ChangeKind::Content,
                    old_revision: Some(revision),
                },
                create_op(later.clone()),
            ],
        );
        planned
            .plan
            .versions
            .push(hfdrive_core::reconcile::PlannedVersion {
                version_id: new_version,
                object,
                display: format::DisplayMetadata {
                    name: "published.bin".to_owned(),
                    modified_at: "2026-11-18T00:00:00Z".to_owned(),
                },
            });

        // Earlier rounds already proved both files' display metadata.
        fixture
            .account
            .upsert_item(registry_item(
                fixture.connection,
                &remote_file,
                Some(remote_digest),
                Some(remote_size),
                Some("2026-06-01T00:00:00Z".to_owned()),
            ))
            .await
            .unwrap();
        fixture
            .account
            .upsert_item(registry_item(
                fixture.connection,
                &published_old,
                Some(Sha256Digest::of(b"stale")),
                Some(1),
                Some("2020-01-01T00:00:00Z".to_owned()),
            ))
            .await
            .unwrap();

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let commit = CommitId::new();
        // Only the first operation committed in this batch; `later.bin`
        // belongs to a later batch and re-plans afterwards.
        advance_base(
            &ctx,
            commit,
            &planned.plan.remote_ops[..1],
            &planned,
            &sources.remote,
        )
        .await
        .unwrap();

        // The remote-only nonempty file keeps its content facts and its
        // display metadata through the base advance.
        let remote_row = fixture
            .account
            .item(fixture.connection, remote_file.item_id)
            .await
            .unwrap()
            .unwrap();
        let (stored_digest, stored_size) = registry_digest(&remote_row);
        assert_eq!(stored_digest, Some(remote_digest));
        assert_eq!(stored_size, Some(remote_size));
        assert!(
            stored_size.is_some_and(|size| size > 0),
            "a known remote file is never zeroed"
        );
        assert_eq!(
            modified_at(&remote_row).as_deref(),
            Some("2026-06-01T00:00:00Z")
        );

        // The published version adopts its planned metadata, not the stale
        // facts of the version it replaced.
        let published_row = fixture
            .account
            .item(fixture.connection, published_item)
            .await
            .unwrap()
            .unwrap();
        let (published_digest, published_size) = registry_digest(&published_row);
        assert_eq!(published_digest, Some(new_digest));
        assert_eq!(published_size, Some(new_size));
        assert_eq!(
            modified_at(&published_row).as_deref(),
            Some("2026-11-18T00:00:00Z")
        );
        assert_eq!(published_row.content_version_id, Some(new_version));

        // The sealed base is the complete remote view overlaid with the
        // committed batch only; the later batch's operation never enters it.
        let rows = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        assert_eq!(
            rows.len(),
            3,
            "the root and the complete remote view are sealed"
        );
        assert!(rows.iter().any(|row| row.item_id == fixture.root_item));
        assert!(rows.iter().any(|row| row.item_id == remote_file.item_id));
        assert!(rows.iter().any(|row| row.item_id == published_item));
        assert!(!rows.iter().any(|row| row.item_id == later.item_id));
        assert!(
            fixture
                .account
                .item(fixture.connection, later.item_id)
                .await
                .unwrap()
                .is_none()
        );

        // A later round that publishes nothing leaves every unchanged
        // version's metadata in place — including the display metadata that
        // round no longer has planned version records for.
        let published_kept =
            ItemState::from_record(&published_new, Some(new_digest), Some(new_size)).unwrap();
        let later_sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![root_state.clone()]).unwrap()),
            remote: Arc::new(
                CatalogView::new(vec![root_state, remote_state, published_kept]).unwrap(),
            ),
            intents: Vec::new(),
        };
        let later_planned = planned_round(fixture.workspace, Vec::new());
        let second_commit = CommitId::new();
        advance_base(
            &ctx,
            second_commit,
            &[],
            &later_planned,
            &later_sources.remote,
        )
        .await
        .unwrap();

        let remote_row = fixture
            .account
            .item(fixture.connection, remote_file.item_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            registry_digest(&remote_row),
            (Some(remote_digest), Some(remote_size))
        );
        assert_eq!(
            modified_at(&remote_row).as_deref(),
            Some("2026-06-01T00:00:00Z")
        );
        let published_row = fixture
            .account
            .item(fixture.connection, published_item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            registry_digest(&published_row),
            (Some(new_digest), Some(new_size))
        );
        assert_eq!(
            modified_at(&published_row).as_deref(),
            Some("2026-11-18T00:00:00Z")
        );
        fixture.state.close().await.unwrap();
    }

    /// K17: a publication round reads active durable work only. Completed
    /// rows are durable history: a round never scans, decodes or sorts them,
    /// so a corrupted history row can never fail one.
    #[tokio::test]
    async fn a_round_never_scans_completed_outbox_history() {
        use crate::sync::outbox::SyncIntent;
        let fixture = connection_fixture().await;
        let completed_op = OperationId::new();
        let queued_item = ItemId::new();
        let queued_op = OperationId::new();

        // The history row: a metadata-only intent driven through its whole
        // legal lifecycle to a durable completion.
        let completed = crate::sync::outbox::intent_entry(
            fixture.connection,
            completed_op,
            None,
            None,
            None,
            0,
            &SyncIntent::Move {
                item_id: *ItemId::new().as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "history.bin".to_owned(),
            },
        )
        .unwrap();
        fixture.account.record_outbox(completed).await.unwrap();
        for transition in [
            OutboxTransition::MetadataReady {
                candidate_commit: CommitId::new(),
                candidate_head_json: serde_json::json!({ "generation": "g1" }),
                expected_etag: "etag-1".to_owned(),
            },
            OutboxTransition::Published,
            OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, completed_op, transition)
                .await
                .unwrap();
        }
        fixture
            .account
            .complete_outbox(fixture.connection, completed_op)
            .await
            .unwrap();

        // One active metadata-only intent: the round still drives real work.
        let queued = crate::sync::outbox::intent_entry(
            fixture.connection,
            queued_op,
            Some(queued_item),
            None,
            None,
            1,
            &SyncIntent::Move {
                item_id: *queued_item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "queued.bin".to_owned(),
            },
        )
        .unwrap();
        fixture.account.record_outbox(queued).await.unwrap();

        // The history row's intent payload is corrupted in place. Any pass
        // that decodes completed history fails on it — the publication round
        // never issues that pass.
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();
        {
            let raw = rusqlite::Connection::open(&database).unwrap();
            raw.execute(
                "UPDATE outbox SET intent_json = '{'
                  WHERE connection_id = ?1 AND operation_id = ?2",
                rusqlite::params![
                    fixture.connection.as_bytes().as_slice(),
                    completed_op.as_bytes().as_slice()
                ],
            )
            .unwrap();
        }
        // Proof the poison is load-bearing: the full-history listing still
        // decodes every row and fails on this one.
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, u32::MAX)
                .await
                .is_err()
        );

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        // The round completes normally: completed history was never read.
        let outcome = run_round(&ctx, true).await.unwrap();
        assert!(outcome.needs_initialize);
        // The active row is still queued work; only history is skipped.
        let active = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(active.len(), 1, "only the active row is work");
        assert_eq!(active[0].operation_id, queued_op);
        assert_ne!(active[0].state, OutboxState::Complete);
        fixture.state.close().await.unwrap();
    }

    // -- K10: head evidence proves its identity ---------------------------

    /// Evaluates `catalog_root_of` against a fresh remote serving `body`, so
    /// no test case mutates storage under a live borrow.
    async fn catalog_root_of_body(
        fixture: &crate::sync::test_support::TestConnection,
        scheduler: &crate::scheduler::Scheduler,
        cancel: &CancellationToken,
        head: &RemoteHead,
        body: Vec<u8>,
    ) -> Result<CatalogRoot, PublishError> {
        let remote = HeadOnlyRemote {
            metadata: Some(bytes::Bytes::from(body)),
            ..Default::default()
        };
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(fixture, &remote, scheduler, cancel, &echo);
        catalog_root_of(&ctx, head).await
    }

    /// Evaluates `head_evidence` against a fresh remote serving `body`, so no
    /// test case mutates storage under a live borrow.
    async fn head_evidence_body(
        fixture: &crate::sync::test_support::TestConnection,
        scheduler: &crate::scheduler::Scheduler,
        cancel: &CancellationToken,
        head: &RemoteHead,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, PublishError> {
        let remote = HeadOnlyRemote {
            metadata: Some(bytes::Bytes::from(body)),
            ..Default::default()
        };
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(fixture, &remote, scheduler, cancel, &echo);
        head_evidence(&ctx, head).await
    }

    #[tokio::test]
    async fn committed_head_evidence_rejects_wrong_commit_or_workspace() {
        use hfdrive_core::storage::Sha256Digest;
        let fixture = connection_fixture().await;
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let commit_id = CommitId::new();
        let catalog_root = Sha256Digest::of(b"catalog-root");
        let head = RemoteHead {
            head: head_record(fixture.workspace, fixture.root_item, commit_id),
            etag: None,
        };

        // The correct body resolves the catalog root and the evidence bundle.
        let correct =
            format::to_commit_bytes(&commit_record(fixture.workspace, commit_id, catalog_root))
                .unwrap();
        let resolved =
            catalog_root_of_body(&fixture, &scheduler, &cancel, &head, correct.clone()).await;
        assert_eq!(resolved.unwrap().digest(), catalog_root);
        let evidence = head_evidence_body(&fixture, &scheduler, &cancel, &head, correct)
            .await
            .unwrap();
        let bundle: CandidateBundle = serde_json::from_value(evidence).unwrap();
        assert_eq!(bundle.commit_v1().unwrap().commit_id, commit_id);

        // A body naming another commit is not this head's namespace.
        let wrong_commit = format::to_commit_bytes(&commit_record(
            fixture.workspace,
            CommitId::new(),
            catalog_root,
        ))
        .unwrap();
        assert!(matches!(
            catalog_root_of_body(&fixture, &scheduler, &cancel, &head, wrong_commit.clone()).await,
            Err(PublishError::UnsupportedFormat)
        ));
        assert!(matches!(
            head_evidence_body(&fixture, &scheduler, &cancel, &head, wrong_commit).await,
            Err(PublishError::UnsupportedFormat)
        ));

        // A body from another workspace is foreign storage, never evidence.
        let wrong_workspace =
            format::to_commit_bytes(&commit_record(WorkspaceId::new(), commit_id, catalog_root))
                .unwrap();
        assert!(matches!(
            catalog_root_of_body(
                &fixture,
                &scheduler,
                &cancel,
                &head,
                wrong_workspace.clone()
            )
            .await,
            Err(PublishError::UnsupportedFormat)
        ));
        assert!(matches!(
            head_evidence_body(&fixture, &scheduler, &cancel, &head, wrong_workspace).await,
            Err(PublishError::UnsupportedFormat)
        ));
        fixture.state.close().await.unwrap();
    }

    // -- K03/G01: destructive actions keep their journaled identity -------

    #[tokio::test]
    async fn rename_and_delete_preserve_replacement_b() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        for kind in [StateActionKind::Rename, StateActionKind::DeletePlaceholder] {
            let from = std::path::PathBuf::from(format!("{kind:?}-source.txt"));
            let to = std::path::PathBuf::from(format!("{kind:?}-target.txt"));
            let source = fixture.root.join(&from);
            let target = fixture.root.join(&to);
            std::fs::write(&source, b"original A").unwrap();
            let original = hfdrive_windows::filesystem::volume::query_file_state(&source).unwrap();
            let row = LocalAction {
                connection_id: fixture.connection,
                action_id: ActionId::new(),
                item_id: Some(ItemId::new()),
                kind,
                expected_file_id: Some(hex_file_id(&original.identity.file_id)),
                expected_generation: Some(3),
                expected_usn: Some(
                    u64::try_from(original.usn.expect("the NTFS guard fixture needs a USN"))
                        .unwrap(),
                ),
                old_version: None,
                new_version: None,
                source_path: Some(from.clone()),
                target_path: (kind == StateActionKind::Rename).then_some(to),
                recovery_path: None,
                state: LocalActionState::Pending,
            };

            // The journaled object A is replaced at the same path by B after
            // planning. Neither destructive action may treat B as A.
            std::fs::remove_file(&source).unwrap();
            std::fs::write(&source, b"replacement B").unwrap();
            let replacement =
                hfdrive_windows::filesystem::volume::query_file_state(&source).unwrap();
            assert_ne!(replacement.identity.file_id, original.identity.file_id);

            assert!(!execute_one_action(&ctx, &row).await.unwrap());
            assert_eq!(std::fs::read(&source).unwrap(), b"replacement B");
            if kind == StateActionKind::Rename {
                assert!(!target.exists());
            } else {
                // Once absence is actually proven, deletion is already done.
                std::fs::remove_file(&source).unwrap();
                assert!(execute_one_action(&ctx, &row).await.unwrap());
            }
        }
        fixture.state.close().await.unwrap();
    }

    // -- G04: target metadata is durable before any effect ---------------

    #[tokio::test]
    async fn create_target_metadata_is_persisted_before_any_effect() {
        use hfdrive_core::reconcile::LocalActionKind;
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        // A remote child of the root: its only ancestor is the fixture's
        // registered root, so creation must work without any intermediate
        // registry row.
        let child = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "remote.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let planned = PlannedRound {
            plan: ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::ReadOnly,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: vec![hfdrive_core::reconcile::LocalAction {
                    action_id: ActionId::new(),
                    item_id: child.item_id,
                    action: LocalActionKind::CreatePlaceholder,
                    expected: None,
                    target: Some(item_state(&child)),
                    local_alias: None,
                }],
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            },
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        plan::persist_plan_records(
            &fixture.account,
            fixture.connection,
            &planned.plan,
            &HashMap::new(),
        )
        .await
        .unwrap();

        // The target record is durable before any effect and before
        // `advance_base`: the create's registry lookup resolves it here.
        let row = fixture
            .account
            .item(fixture.connection, child.item_id)
            .await
            .unwrap()
            .expect("the create target's metadata is persisted with the plan");
        assert_eq!(row.name, "remote.txt");
        assert_eq!(row.parent_id, Some(fixture.root_item));
        assert_eq!(row.kind, hfdrive_state::ItemKind::File);
        assert_eq!(row.content_version_id, child.content_version_id);
        let (_, size) = plan::registry_digest(&row);
        assert_eq!(size, Some(4), "the bound version's size is durable too");

        // The executor's create resolves its identity and size from exactly
        // this row (`placeholder_identity`'s lookup) and never needs
        // `advance_base` to have run first.
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let action = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap()
            .remove(0);
        let (identity, size, directory) = placeholder_identity(&ctx, &action).await.unwrap();
        assert_eq!(
            identity,
            apply::file_identity(
                fixture.workspace,
                child.item_id,
                child.content_version_id.unwrap(),
            )
        );
        assert_eq!(size, 4);
        assert!(!directory);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn rematerialized_create_binds_generation_zero_before_execution() {
        use hfdrive_core::reconcile::{CatalogView, LocalActionKind};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "selected.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&child),
                &[],
            ))
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, child.item_id, true)
            .await
            .unwrap();
        fixture
            .account
            .set_subtree_excluded(fixture.connection, child.item_id, false)
            .await
            .unwrap();
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root)]).unwrap()),
            remote: Arc::new(
                CatalogView::new(vec![item_state(&root), item_state(&child)]).unwrap(),
            ),
            intents: Vec::new(),
        };
        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert_eq!(planned.plan.local_actions.len(), 1);
        assert_eq!(
            planned.plan.local_actions[0].action,
            LocalActionKind::CreatePlaceholder
        );
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let facts = bind_action_facts(&context, &planned.plan, &sources)
            .await
            .unwrap();
        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        let actions = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].expected_generation, Some(0));
        assert_eq!(
            actions[0].target_path.as_deref(),
            Some(std::path::Path::new("selected.txt"))
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_create_target_occupied_by_a_foreign_object_is_preserved() {
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        // The target is a plain local file the plan knows nothing about.
        let path = std::path::PathBuf::from("occupied.txt");
        std::fs::write(fixture.root.join(&path), b"foreign bytes").unwrap();
        let version = VersionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id: ActionId::new(),
            item_id: Some(ItemId::new()),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: Some(version),
            source_path: None,
            target_path: Some(path.clone()),
            recovery_path: None,
            state: LocalActionState::Pending,
        };
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: row.item_id.unwrap(),
                parent_id: Some(fixture.root_item),
                name: "occupied.txt".to_owned(),
                name_key: "occupied.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: OperationId::new(),
                content_version_id: Some(version),
                deleted: false,
                metadata_json: serde_json::json!({ "size": 13 }),
            })
            .await
            .unwrap();
        fixture
            .account
            .bump_observation(fixture.connection, row.item_id.unwrap(), None)
            .await
            .unwrap();

        // A real creation entry reports `AlreadyExists` for the occupied
        // path; the occupant is not this item's placeholder, so it becomes a
        // separately identified local creation instead of being adopted as
        // this remote item's replacement content or retrying forever.
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        assert_eq!(
            execute_pending_actions(&ctx).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 1
            }
        );
        assert_eq!(
            std::fs::read(fixture.root.join(&path)).unwrap(),
            b"foreign bytes"
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].state, LocalActionState::Requeued);
        let entries = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let SyncIntent::Create {
            item_id: created,
            parent_id,
            name,
            kind,
            content,
        } = parse_intent(&entries[0]).unwrap()
        else {
            panic!("the foreign occupant is preserved as its own local creation");
        };
        assert_ne!(
            created,
            *row.item_id.unwrap().as_uuid(),
            "the occupant never becomes this item's content"
        );
        assert_eq!(parent_id, *fixture.root_item.as_uuid());
        assert_eq!(name, "occupied.txt");
        assert_eq!(kind, IntentKind::File);
        assert!(
            content.is_some(),
            "a file creation carries its own fresh payload identity"
        );
        let created = ItemId::from_uuid(created).unwrap();
        assert_eq!(entries[0].item_id, Some(created));
        let registered = fixture
            .account
            .item(fixture.connection, created)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registered.parent_id, Some(fixture.root_item));
        assert_eq!(registered.name, "occupied.txt");
        assert_eq!(registered.content_version_id, None);
        let remote_row = fixture
            .account
            .item(fixture.connection, row.item_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            remote_row.content_version_id,
            Some(version),
            "the remote item keeps its own content binding"
        );
        assert_eq!(
            execute_pending_actions(&ctx).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 1
            }
        );
        require_namespace_application(&ctx).await.unwrap();
        assert_eq!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap(),
            entries
        );
        assert_eq!(
            std::fs::read(fixture.root.join(&path)).unwrap(),
            b"foreign bytes"
        );
        fixture.state.close().await.unwrap();
    }

    /// The occupied create survives through the **next round**: the occupant
    /// is reconciled as its own local creation against the remote-only
    /// addition at the same name, and normal name-conflict resolution retains
    /// both files — the remote item keeps its own content identity and the
    /// foreign bytes are never adopted or overwritten.
    #[tokio::test]
    async fn an_occupied_create_keeps_both_files_through_the_next_round() {
        use hfdrive_core::reconcile::{ConflictKind, ConflictOutcome, LocalActionKind};
        use hfdrive_core::storage::{PayloadKey, Sha256Digest, XetFileId};
        let fixture = connection_fixture().await;
        // An established connection whose sealed base is not root-only.
        let applied = CommitId::new();
        let base_revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let other = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "other.bin",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        record_common_bases(
            &fixture.account,
            fixture.connection,
            applied,
            &[root.clone(), other.clone()],
        )
        .await
        .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(applied))
            .await
            .unwrap();
        // The remote added one file at a name a local file already holds.
        let remote_version = VersionId::new();
        let remote_file = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "occupied.txt",
            ItemKind::File,
            Some(remote_version),
            OperationId::new(),
        );
        let base = Arc::new(CatalogView::new(vec![item_state(&root), item_state(&other)]).unwrap());
        let remote_view = Arc::new(
            CatalogView::new(vec![
                item_state(&root),
                item_state(&other),
                item_state(&remote_file),
            ])
            .unwrap(),
        );
        let bytes = b"foreign bytes";
        std::fs::write(fixture.root.join("occupied.txt"), bytes).unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let context = round_context(&fixture, &remote, &scheduler, &cancel, &echo);

        // The first round journals the remote-only placeholder creation; its
        // guarded create refuses the foreign occupant.
        let sources = PlanSources {
            base: base.clone(),
            remote: remote_view.clone(),
            intents: Vec::new(),
        };
        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert_eq!(planned.plan.local_actions.len(), 1);
        assert_eq!(
            planned.plan.local_actions[0].action,
            LocalActionKind::CreatePlaceholder
        );
        assert_eq!(planned.plan.local_actions[0].item_id, remote_file.item_id);
        let first_facts = bind_action_facts(&context, &planned.plan, &sources)
            .await
            .unwrap();
        plan::persist_plan_records(
            &fixture.account,
            fixture.connection,
            &planned.plan,
            &first_facts,
        )
        .await
        .unwrap();
        assert_eq!(
            execute_pending_actions(&context).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 1
            },
        );
        assert_eq!(
            std::fs::read(fixture.root.join("occupied.txt")).unwrap(),
            bytes
        );

        // The replacement is the occupant's own local creation with its own
        // fresh payload, bound before it may plan.
        let entries = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let operation = entries[0].operation_id;
        let created = match parse_intent(&entries[0]).unwrap() {
            SyncIntent::Create { item_id, .. } => ItemId::from_uuid(item_id).unwrap(),
            other => panic!("the occupant is preserved as its own local creation, got {other:?}"),
        };
        assert_ne!(created, remote_file.item_id);
        let snapshot_id = SnapshotId::new();
        let staged = fixture.directory.path().join("occupied.snap");
        std::fs::write(&staged, bytes).unwrap();
        fixture
            .account
            .begin_snapshot(fixture.connection, snapshot_id, staged)
            .await
            .unwrap();
        fixture
            .account
            .bind_snapshot_operation(fixture.connection, snapshot_id, operation)
            .await
            .unwrap();
        fixture
            .account
            .complete_snapshot(
                fixture.connection,
                snapshot_id,
                bytes.len() as u64,
                Sha256Digest::of(bytes),
            )
            .await
            .unwrap();
        fixture
            .account
            .transition_outbox(
                fixture.connection,
                operation,
                OutboxTransition::SnapshotReady { snapshot_id },
            )
            .await
            .unwrap();
        let ready = fixture
            .account
            .transition_outbox(
                fixture.connection,
                operation,
                OutboxTransition::PayloadReady {
                    object_ref: ObjectRef {
                        key: PayloadKey::new(UploadId::new()),
                        sha256: Sha256Digest::of(bytes),
                        size: bytes.len() as u64,
                        xet_file_id: XetFileId::new("0123456789abcdef".repeat(4)).unwrap(),
                    },
                },
            )
            .await
            .unwrap();

        // The next round reconciles the local creation against the remote
        // addition at one name: normal name-conflict resolution keeps both.
        let second_sources = PlanSources {
            intents: build_local_intents(std::slice::from_ref(&ready), &base, &remote_view),
            base: base.clone(),
            remote: remote_view.clone(),
        };
        assert_eq!(second_sources.intents.len(), 1);
        let second = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &second_sources,
        )
        .await
        .unwrap();
        assert_eq!(second.plan.conflicts.len(), 1);
        let conflict = &second.plan.conflicts[0];
        assert_eq!(conflict.kind, ConflictKind::NameCollision);
        assert_eq!(conflict.outcome, ConflictOutcome::KeepBoth);
        assert_eq!(conflict.sides.len(), 2);
        assert_eq!(
            [conflict.item_id, conflict.preserved_item_id.unwrap()]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            [remote_file.item_id, created]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            "the conflict is exactly the remote item against the occupant's own creation",
        );
        // The remote item keeps its own identity and content binding; the
        // occupant's bytes are never published as its content.
        let materialized = second
            .plan
            .local_actions
            .iter()
            .find(|action| action.action == LocalActionKind::CreatePlaceholder)
            .expect("the remote item is still materialized as its own placeholder");
        assert_eq!(materialized.item_id, remote_file.item_id);
        assert_eq!(
            materialized.target.as_ref().unwrap().content_version_id,
            Some(remote_version)
        );
        assert_eq!(second.plan.remote_ops.len(), 1);
        assert_eq!(second.plan.remote_ops[0].record.item_id, created);
        // Exactly one side keeps the contested name; the loser is preserved
        // under its deterministic conflict name.
        let placeholder_name = &materialized.target.as_ref().unwrap().name;
        let created_name = &second.plan.remote_ops[0].record.name;
        assert_ne!(placeholder_name, created_name);
        assert_eq!(
            [placeholder_name, created_name]
                .iter()
                .filter(|name| **name == "occupied.txt")
                .count(),
            1,
        );
        let loser_name = if placeholder_name == "occupied.txt" {
            created_name
        } else {
            placeholder_name
        };
        assert_eq!(conflict.preserved_name.as_ref(), Some(loser_name));
        assert_eq!(conflict.preserved_parent_id, Some(fixture.root_item));

        // The conflict is durable before any effect and the bytes stay put.
        let second_facts = bind_action_facts(&context, &second.plan, &second_sources)
            .await
            .unwrap();
        plan::persist_plan_records(
            &fixture.account,
            fixture.connection,
            &second.plan,
            &second_facts,
        )
        .await
        .unwrap();
        let recorded = fixture
            .account
            .conflict(fixture.connection, conflict.conflict_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recorded.item_id, conflict.item_id);
        assert_eq!(
            std::fs::read(fixture.root.join("occupied.txt")).unwrap(),
            bytes
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn first_attach_nested_occupied_file_reconciles_after_parent_materializes() {
        use hfdrive_core::reconcile::{CatalogView, LocalOrigin};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let docs = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "docs",
            ItemKind::Directory,
            None,
            revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(docs.item_id),
            "occupied.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        let remote_view = Arc::new(
            CatalogView::new(vec![
                item_state(&root),
                item_state(&docs),
                item_state(&child),
            ])
            .unwrap(),
        );
        std::fs::create_dir(fixture.root.join("docs")).unwrap();
        std::fs::write(fixture.root.join(rel(&["docs", "occupied.txt"])), b"local").unwrap();
        fixture
            .account
            .upsert_items(vec![
                plan::target_registry_item(fixture.connection, &item_state(&docs), &[]),
                plan::target_registry_item(fixture.connection, &item_state(&child), &[]),
            ])
            .await
            .unwrap();
        let action_id = ActionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(child.item_id),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: child.content_version_id,
            source_path: None,
            target_path: Some(rel(&["docs", "occupied.txt"])),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(record_requeued_intent(&ctx, &row).await.unwrap());
        let operation = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let created = entry.item_id.unwrap();
        assert_ne!(created, child.item_id);
        let planned = PlannedRound {
            plan: ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::Writable,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: Vec::new(),
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            },
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        let head = CommitId::new();
        advance_base_with_requeued(&ctx, head, &[], &planned, &remote_view)
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, head)
            .await
            .unwrap();
        let names: BTreeMap<_, _> = sealed
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                (record.name.clone(), record.item_id)
            })
            .collect();
        assert!(names.contains_key("docs"));
        assert!(!names.contains_key("occupied.txt"));
        let (object, _snapshot) = staged_object(&fixture, b"local");
        let intent = parse_intent(&entry).unwrap();
        let local = intent
            .to_local_intent(
                operation,
                LocalOrigin::LocalEdit,
                0,
                "occupied.txt",
                Some(&object),
            )
            .unwrap();
        let sources = PlanSources {
            base: Arc::new(CatalogView::new(vec![item_state(&root), item_state(&docs)]).unwrap()),
            remote: remote_view,
            intents: vec![local],
        };
        let next = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        assert!(
            next.plan
                .remote_ops
                .iter()
                .any(|op| op.record.item_id == created)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn first_attach_occupied_directory_requeues_as_separate_directory_create() {
        let fixture = connection_fixture().await;
        let item = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "occupied",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&item),
                &[],
            ))
            .await
            .unwrap();
        std::fs::create_dir(fixture.root.join("occupied")).unwrap();
        std::fs::write(fixture.root.join(rel(&["occupied", "local.txt"])), b"keep").unwrap();
        let action_id = ActionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(item.item_id),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: None,
            target_path: Some(std::path::PathBuf::from("occupied")),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(record_requeued_intent(&ctx, &row).await.unwrap());
        let entry = fixture
            .account
            .outbox_entry(
                fixture.connection,
                OperationId::from_uuid(*action_id.as_uuid()).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let created = match parse_intent(&entry).unwrap() {
            SyncIntent::Create {
                item_id,
                parent_id,
                name,
                kind,
                content,
            } => {
                assert_eq!(parent_id, *fixture.root_item.as_uuid());
                assert_eq!(name, "occupied");
                assert_eq!(kind, IntentKind::Directory);
                assert!(content.is_none());
                ItemId::from_uuid(item_id).unwrap()
            }
            other => panic!("foreign directory must be a fresh Create, got {other:?}"),
        };
        assert_ne!(created, item.item_id);
        let registered = fixture
            .account
            .item(fixture.connection, created)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(registered.kind, hfdrive_state::ItemKind::Directory);
        assert_eq!(registered.content_version_id, None);
        assert_eq!(
            std::fs::read(fixture.root.join(rel(&["occupied", "local.txt"]))).unwrap(),
            b"keep"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn refused_first_attach_directory_create_defers_descendant_actions() {
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let docs = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "docs",
            ItemKind::Directory,
            None,
            revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(docs.item_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        std::fs::create_dir(fixture.root.join("docs")).unwrap();
        std::fs::write(fixture.root.join(rel(&["docs", "foreign.txt"])), b"keep").unwrap();
        let parent_action = ActionId::new();
        let child_action = ActionId::new();
        let parent_core = hfdrive_core::reconcile::LocalAction {
            action_id: parent_action,
            item_id: docs.item_id,
            action: hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder,
            expected: None,
            target: Some(item_state(&docs)),
            local_alias: None,
        };
        let child_core = hfdrive_core::reconcile::LocalAction {
            action_id: child_action,
            item_id: child.item_id,
            action: hfdrive_core::reconcile::LocalActionKind::CreatePlaceholder,
            expected: None,
            target: Some(item_state(&child)),
            local_alias: None,
        };
        let plan = ReconcilePlan {
            workspace_id: fixture.workspace,
            mode: ReconcileMode::Writable,
            remote_ops: Vec::new(),
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: vec![child_core, parent_core],
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        let facts = HashMap::from([
            (
                parent_action,
                plan::ActionFacts {
                    source_path: None,
                    target_path: Some(std::path::PathBuf::from("docs")),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
            (
                child_action,
                plan::ActionFacts {
                    source_path: None,
                    target_path: Some(rel(&["docs", "child.txt"])),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            ),
        ]);
        plan::persist_plan_records(&fixture.account, fixture.connection, &plan, &facts)
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        CREATE_TARGET.with(|expectation| {
            expectation.borrow_mut().extend([
                ExpectedCreation {
                    base: fixture.root.clone(),
                    workspace: fixture.workspace,
                    size: 0,
                    directory: true,
                    identity: Some(apply::directory_identity(fixture.workspace, docs.item_id)),
                },
                ExpectedCreation {
                    base: fixture.root.join("docs"),
                    workspace: fixture.workspace,
                    size: 4,
                    directory: false,
                    identity: Some(apply::file_identity(
                        fixture.workspace,
                        child.item_id,
                        child.content_version_id.unwrap(),
                    )),
                },
            ]);
        });
        CREATED_PLACEHOLDERS.with(|created| assert!(created.borrow().is_empty()));
        assert_eq!(
            execute_pending_actions(&ctx).await.unwrap(),
            LocalActionOutcome {
                applied: 0,
                requeued: 1,
            }
        );
        require_namespace_application(&ctx).await.unwrap();
        assert_eq!(
            CREATE_TARGET.with(|expectation| expectation.borrow().len()),
            1,
            "the child create was never attempted"
        );
        assert!(CREATED_PLACEHOLDERS.with(|created| created.borrow().is_empty()));
        let child_row = fixture
            .account
            .local_action(fixture.connection, child_action)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(child_row.state, LocalActionState::Pending);
        let entries = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1, "only the parent replacement is recorded");
        assert_ne!(entries[0].item_id, Some(docs.item_id));
        assert_eq!(
            std::fs::read(fixture.root.join(rel(&["docs", "foreign.txt"]))).unwrap(),
            b"keep"
        );
        let remote_view = Arc::new(
            hfdrive_core::reconcile::CatalogView::new(vec![item_state(&root), item_state(&docs)])
                .unwrap(),
        );
        let retained = PlannedRound {
            plan: plan.clone(),
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        let head = CommitId::new();
        let batch_ops = [hfdrive_core::reconcile::RemoteOp {
            record: child.clone(),
            change: format::ChangeKind::Create,
            old_revision: None,
        }];
        advance_base_with_requeued(&ctx, head, &batch_ops, &retained, &remote_view)
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, head)
            .await
            .unwrap();
        let states = sealed
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                item_state(&record)
            })
            .collect::<Vec<_>>();
        let base = hfdrive_core::reconcile::CatalogView::new(states).unwrap();
        assert!(base.get(docs.item_id).is_none());
        assert!(base.get(child.item_id).is_none());
        CREATE_TARGET.with(|expectation| expectation.borrow_mut().clear());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn requeued_old_parent_does_not_retain_batch_reparented_child() {
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let old_parent = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "old",
            ItemKind::Directory,
            None,
            revision,
        );
        let new_parent = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "new",
            ItemKind::Directory,
            None,
            revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(old_parent.item_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        std::fs::create_dir(fixture.root.join("old")).unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&old_parent),
                &[],
            ))
            .await
            .unwrap();
        let action_id = ActionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(old_parent.item_id),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: None,
            target_path: Some(std::path::PathBuf::from("old")),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(record_requeued_intent(&ctx, &row).await.unwrap());
        let remote_view = Arc::new(
            hfdrive_core::reconcile::CatalogView::new(vec![
                item_state(&root),
                item_state(&old_parent),
                item_state(&new_parent),
                item_state(&child),
            ])
            .unwrap(),
        );
        let planned = PlannedRound {
            plan: ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::Writable,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: Vec::new(),
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            },
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        let moved = ItemRecord {
            parent_id: Some(new_parent.item_id),
            ..child.clone()
        };
        let batch_ops = [hfdrive_core::reconcile::RemoteOp {
            record: moved,
            change: format::ChangeKind::Location,
            old_revision: Some(child.item_revision),
        }];
        let head = CommitId::new();
        advance_base_with_requeued(&ctx, head, &batch_ops, &planned, &remote_view)
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, head)
            .await
            .unwrap();
        let states = sealed
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                item_state(&record)
            })
            .collect::<Vec<_>>();
        let base = hfdrive_core::reconcile::CatalogView::new(states).unwrap();
        assert!(base.get(old_parent.item_id).is_none());
        assert_eq!(
            base.get(child.item_id).and_then(|state| state.parent_id),
            Some(new_parent.item_id)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn requeued_batch_only_directory_retains_batch_descendants() {
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            revision,
        );
        let docs = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "docs",
            ItemKind::Directory,
            None,
            revision,
        );
        let child = item_record(
            ItemId::new(),
            Some(docs.item_id),
            "child.txt",
            ItemKind::File,
            Some(VersionId::new()),
            revision,
        );
        std::fs::create_dir(fixture.root.join("docs")).unwrap();
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&docs),
                &[],
            ))
            .await
            .unwrap();
        let action_id = ActionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(docs.item_id),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: None,
            source_path: None,
            target_path: Some(std::path::PathBuf::from("docs")),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(record_requeued_intent(&ctx, &row).await.unwrap());
        let remote_view =
            Arc::new(hfdrive_core::reconcile::CatalogView::new(vec![item_state(&root)]).unwrap());
        let planned = PlannedRound {
            plan: ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::Writable,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: Vec::new(),
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            },
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        let batch_ops = [
            hfdrive_core::reconcile::RemoteOp {
                record: docs.clone(),
                change: format::ChangeKind::Create,
                old_revision: None,
            },
            hfdrive_core::reconcile::RemoteOp {
                record: child.clone(),
                change: format::ChangeKind::Create,
                old_revision: None,
            },
        ];
        let head = CommitId::new();
        advance_base_with_requeued(&ctx, head, &batch_ops, &planned, &remote_view)
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, head)
            .await
            .unwrap();
        let states = sealed
            .iter()
            .map(|row| {
                let record = format::from_item_record_bytes(row.item_json.as_bytes()).unwrap();
                item_state(&record)
            })
            .collect::<Vec<_>>();
        let base = hfdrive_core::reconcile::CatalogView::new(states).unwrap();
        assert!(base.get(docs.item_id).is_none());
        assert!(base.get(child.item_id).is_none());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn completed_replacement_identity_survives_base_advance() {
        let fixture = connection_fixture().await;
        let target = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "occupied.txt",
            ItemKind::File,
            Some(VersionId::new()),
            OperationId::new(),
        );
        fixture
            .account
            .upsert_item(plan::target_registry_item(
                fixture.connection,
                &item_state(&target),
                &[],
            ))
            .await
            .unwrap();
        std::fs::write(fixture.root.join("occupied.txt"), b"local").unwrap();
        let action_id = ActionId::new();
        let row = LocalAction {
            connection_id: fixture.connection,
            action_id,
            item_id: Some(target.item_id),
            kind: StateActionKind::CreatePlaceholder,
            expected_file_id: None,
            expected_generation: None,
            expected_usn: None,
            old_version: None,
            new_version: target.content_version_id,
            source_path: None,
            target_path: Some(std::path::PathBuf::from("occupied.txt")),
            recovery_path: None,
            state: LocalActionState::Requeued,
        };
        fixture
            .account
            .record_local_action(row.clone())
            .await
            .unwrap();
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        assert!(record_requeued_intent(&ctx, &row).await.unwrap());
        let operation = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        let entry = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        let created = entry.item_id.unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: String::new(),
            },
            hfdrive_state::OutboxTransition::Published,
            hfdrive_state::OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, operation, transition)
                .await
                .unwrap();
        }
        apply::complete_publication(&fixture.account, fixture.connection, operation)
            .await
            .unwrap();
        let created_row = fixture
            .account
            .item(fixture.connection, created)
            .await
            .unwrap()
            .unwrap();
        let mut created_record = hfdrive_core::format::ItemRecord {
            item_id: created_row.item_id,
            parent_id: created_row.parent_id,
            name: created_row.name.clone(),
            kind: match created_row.kind {
                hfdrive_state::ItemKind::File => ItemKind::File,
                hfdrive_state::ItemKind::Directory => ItemKind::Directory,
            },
            item_revision: created_row.revision,
            content_version_id: created_row.content_version_id,
            deleted: created_row.deleted,
            content_operation: created_row.revision,
            location_operation: created_row.revision,
            deletion_operation: None,
        };
        created_record.content_version_id = Some(VersionId::new());
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            OperationId::new(),
        );
        let committed = Arc::new(
            hfdrive_core::reconcile::CatalogView::new(vec![
                item_state(&root),
                item_state(&created_record),
            ])
            .unwrap(),
        );
        let planned = PlannedRound {
            plan: ReconcilePlan {
                workspace_id: fixture.workspace,
                mode: ReconcileMode::Writable,
                remote_ops: Vec::new(),
                versions: Vec::new(),
                changes: Vec::new(),
                operation_ids: Vec::new(),
                local_actions: Vec::new(),
                conflicts: Vec::new(),
                aliases: Vec::new(),
                intents: Vec::new(),
            },
            outcomes: Vec::new(),
            retain_base: HashSet::new(),
        };
        let commit = CommitId::new();
        advance_base(&ctx, commit, &[], &planned, &committed)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(fixture.connection, BaselineKind::Applied, Some(commit))
            .await
            .unwrap();
        let refreshed = fixture
            .account
            .item(fixture.connection, created)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            refreshed.metadata_json.get("file_id"),
            created_row.metadata_json.get("file_id")
        );
        let live = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("occupied.txt"),
        )
        .unwrap();
        assert!(matches!(
            crate::sync::observe::create_target_occupant(
                &fixture.account,
                fixture.connection,
                fixture.root_item,
                std::path::Path::new("occupied.txt"),
                &live,
            )
            .await,
            Some(crate::sync::observe::CreateTargetOccupant::ReplacementContent {
                item_id,
                completed: true,
                same_object: true,
            }) if item_id == created
        ));
        std::fs::write(fixture.root.join("occupied.txt"), b"edited").unwrap();
        let edited = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            std::path::Path::new("occupied.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            edited,
            crate::sync::observe::Classification::ContentChanged { item_id, .. }
                if item_id == created
        ));
        std::fs::remove_file(fixture.root.join("occupied.txt")).unwrap();
        std::fs::write(fixture.root.join("occupied.txt"), b"new occupant").unwrap();
        let replaced = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            std::path::Path::new("occupied.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            replaced,
            crate::sync::observe::Classification::Created {
                item_id,
                replaces: None,
                ..
            } if item_id != created
        ));
        fixture.state.close().await.unwrap();
    }

    // -- G07: action source/target paths --------------------------------

    #[tokio::test]
    async fn rename_binding_uses_distinct_expected_and_target_paths() {
        use hfdrive_core::reconcile::{CatalogView, LocalActionKind};
        let fixture = connection_fixture().await;
        let base_revision = OperationId::new();
        let move_op = OperationId::new();
        let case_op = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let docs = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "docs",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let report = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "report.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let photo = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "photo.jpg",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        // Remote round: `report.txt` moved into `docs` **and** renamed;
        // `photo.jpg` renamed to its case-only spelling `Photo.JPG`.
        let moved = ItemRecord {
            name: "report-2026.txt".to_owned(),
            parent_id: Some(docs.item_id),
            item_revision: move_op,
            content_operation: move_op,
            location_operation: move_op,
            ..report.clone()
        };
        let case_renamed = ItemRecord {
            name: "Photo.JPG".to_owned(),
            item_revision: case_op,
            content_operation: case_op,
            location_operation: case_op,
            ..photo.clone()
        };
        let base = CatalogView::new(vec![
            item_state(&root),
            item_state(&docs),
            item_state(&report),
            item_state(&photo),
        ])
        .unwrap();
        let remote_view = CatalogView::new(vec![
            item_state(&root),
            item_state(&docs),
            item_state(&moved),
            item_state(&case_renamed),
        ])
        .unwrap();
        let sources = PlanSources {
            base: Arc::new(base),
            remote: Arc::new(remote_view),
            intents: Vec::new(),
        };
        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        let renames: Vec<_> = planned
            .plan
            .local_actions
            .iter()
            .filter(|action| action.action == LocalActionKind::Rename)
            .collect();
        assert_eq!(
            renames.len(),
            2,
            "exactly the moved file and the case-only rename apply locally"
        );

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let facts = bind_action_facts(&ctx, &planned.plan, &sources)
            .await
            .unwrap();
        for action in renames {
            let fact = &facts[&action.action_id];
            let source = fact.source_path.as_ref().unwrap();
            let target = fact.target_path.as_ref().unwrap();
            assert_ne!(
                source, target,
                "a rename's source and target paths must differ"
            );
            match action.item_id {
                id if id == report.item_id => {
                    // Source is the expected/base location; target is the
                    // reconciled location in the planned target namespace.
                    assert_eq!(source, &rel(&["report.txt"]));
                    assert_eq!(target, &rel(&["docs", "report-2026.txt"]));
                }
                id if id == photo.item_id => {
                    assert_eq!(source, &rel(&["photo.jpg"]));
                    assert_eq!(target, &rel(&["Photo.JPG"]));
                    assert!(hfdrive_windows::filesystem::names::windows_case_equivalent(
                        &source.to_string_lossy(),
                        &target.to_string_lossy()
                    ));
                    assert!(!hfdrive_windows::filesystem::names::windows_exact_equal(
                        &source.to_string_lossy(),
                        &target.to_string_lossy()
                    ));
                }
                other => panic!("unexpected rename item {other}"),
            }
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn update_binding_follows_a_renamed_parent_directory() {
        use hfdrive_core::reconcile::{CatalogView, LocalActionKind};
        let fixture = connection_fixture().await;
        let base_revision = OperationId::new();
        let move_op = OperationId::new();
        let content_op = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let old_parent = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "docs",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let notes = item_record(
            ItemId::new(),
            Some(old_parent.item_id),
            "notes.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        // Remote round: the parent directory is renamed and the file's
        // content version changes.
        let new_parent = ItemRecord {
            name: "docs-2026".to_owned(),
            item_revision: move_op,
            content_operation: move_op,
            location_operation: move_op,
            ..old_parent.clone()
        };
        let updated = ItemRecord {
            content_version_id: Some(VersionId::new()),
            item_revision: content_op,
            content_operation: content_op,
            ..notes.clone()
        };
        let base = CatalogView::new(vec![
            item_state(&root),
            item_state(&old_parent),
            item_state(&notes),
        ])
        .unwrap();
        let remote_view = CatalogView::new(vec![
            item_state(&root),
            item_state(&new_parent),
            item_state(&updated),
        ])
        .unwrap();
        let sources = PlanSources {
            base: Arc::new(base),
            remote: Arc::new(remote_view),
            intents: Vec::new(),
        };
        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        let update = planned
            .plan
            .local_actions
            .iter()
            .find(|action| {
                action.action == LocalActionKind::UpdatePlaceholder
                    && action.item_id == notes.item_id
            })
            .expect("the content change applies locally");
        std::fs::create_dir(fixture.root.join("docs")).unwrap();
        std::fs::write(fixture.root.join(rel(&["docs", "notes.txt"])), b"old bytes").unwrap();
        for (record, path) in [
            (&old_parent, rel(&["docs"])),
            (&notes, rel(&["docs", "notes.txt"])),
        ] {
            fixture
                .account
                .upsert_item(registry_item(fixture.connection, record, None, None, None))
                .await
                .unwrap();
            let live =
                hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(path))
                    .unwrap();
            fixture
                .account
                .bump_observation(
                    fixture.connection,
                    record.item_id,
                    live.usn.and_then(|usn| u64::try_from(usn).ok()),
                )
                .await
                .unwrap();
        }
        let original = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join(rel(&["docs", "notes.txt"])),
        )
        .unwrap();
        assert!(
            original.usn.is_some(),
            "the NTFS regression requires a real USN"
        );
        let remote = HeadOnlyRemote {
            records: [
                notes.content_version_id.unwrap(),
                updated.content_version_id.unwrap(),
            ]
            .into_iter()
            .map(|version| {
                (
                    hfdrive_publication::MetadataRecord::Version(version),
                    crate::sync::test_support::version_metadata(fixture.workspace, version),
                )
            })
            .collect(),
            ..Default::default()
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let facts = bind_action_facts(&ctx, &planned.plan, &sources)
            .await
            .unwrap();
        let fact = &facts[&update.action_id];
        // The source resolves in the expected/base namespace (old parent);
        // the target resolves in the reconciled target namespace (new parent).
        assert_eq!(
            fact.source_path.as_ref().unwrap(),
            &rel(&["docs", "notes.txt"])
        );
        assert_eq!(
            fact.target_path.as_ref().unwrap(),
            &rel(&["docs-2026", "notes.txt"])
        );
        assert_ne!(fact.source_path, fact.target_path);
        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        let rename = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap()
            .into_iter()
            .find(|action| action.kind == StateActionKind::Rename)
            .unwrap();
        // Land the parent first, exactly as the journal requires. The child's
        // old source is now absent, but its file identity and USN are intact.
        assert!(execute_one_action(&ctx, &rename).await.unwrap());
        apply::complete_action(
            &fixture.account,
            &rename,
            &fixture.root,
            LocalActionState::Applied,
            &mut *echo.lock().await,
        )
        .await
        .unwrap();
        assert!(!fixture.root.join("docs").exists());
        UPDATE_TARGET.with(|target| {
            *target.borrow_mut() = Some((
                fixture.root.join(rel(&["docs-2026", "notes.txt"])),
                apply::file_identity(
                    fixture.workspace,
                    notes.item_id,
                    updated.content_version_id.unwrap(),
                ),
                original,
            ))
        });
        assert_eq!(
            execute_pending_actions(&ctx).await.unwrap(),
            LocalActionOutcome {
                applied: 1,
                requeued: 0
            }
        );
        UPDATE_TARGET
            .with(|target| assert!(target.borrow().is_none(), "the child update was dispatched"));
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, update.action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Applied
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "an applied ancestor rename must never synthesize a local Delete"
        );
        assert_eq!(
            std::fs::read(fixture.root.join(rel(&["docs-2026", "notes.txt"]))).unwrap(),
            b"old bytes"
        );

        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn relocated_child_update_rejects_changed_guards_without_inventing_delete() {
        for changed in ["identity", "generation", "usn", "unknown_usn"] {
            let fixture = connection_fixture().await;
            let item = ItemId::new();
            let source = rel(&["before", "child.txt"]);
            let target = rel(&["after", "child.txt"]);
            std::fs::create_dir(fixture.root.join("before")).unwrap();
            std::fs::write(fixture.root.join(&source), b"original bytes").unwrap();
            let live =
                hfdrive_windows::filesystem::volume::query_file_state(&fixture.root.join(&source))
                    .unwrap();
            let usn =
                u64::try_from(live.usn.expect("the NTFS regression requires a real USN")).unwrap();
            let observation = fixture
                .account
                .bump_observation(fixture.connection, item, Some(usn))
                .await
                .unwrap();
            let row = LocalAction {
                connection_id: fixture.connection,
                action_id: ActionId::new(),
                item_id: Some(item),
                kind: StateActionKind::UpdatePlaceholder,
                expected_file_id: Some(hex_file_id(&live.identity.file_id)),
                expected_generation: Some(observation.generation),
                expected_usn: if changed == "unknown_usn" {
                    None
                } else {
                    Some(usn)
                },
                old_version: Some(VersionId::new()),
                new_version: Some(VersionId::new()),
                source_path: Some(source),
                target_path: Some(target.clone()),
                recovery_path: None,
                state: LocalActionState::Pending,
            };
            fixture
                .account
                .record_local_action(row.clone())
                .await
                .unwrap();
            std::fs::rename(fixture.root.join("before"), fixture.root.join("after")).unwrap();
            match changed {
                "identity" => {
                    std::fs::rename(
                        fixture.root.join(&target),
                        fixture.root.join("preserved.txt"),
                    )
                    .unwrap();
                    std::fs::write(fixture.root.join(&target), b"foreign bytes").unwrap();
                }
                "generation" => {
                    fixture
                        .account
                        .bump_observation(fixture.connection, item, Some(usn))
                        .await
                        .unwrap();
                }
                "usn" => {
                    std::fs::write(fixture.root.join(&target), b"new local bytes").unwrap();
                }
                _ => {}
            }
            let preserved = std::fs::read(fixture.root.join(&target)).unwrap();
            let remote = HeadOnlyRemote::default();
            let scheduler = crate::scheduler::Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
            let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
            assert!(
                expected_guard_state(&ctx, &row).await.unwrap().is_none(),
                "{changed}"
            );
            assert!(
                matches!(
                    execute_pending_actions(&ctx).await,
                    Err(PublishError::LocalApply(_))
                ),
                "an unproven target remains blocked instead of becoming Delete: {changed}"
            );
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, row.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Requeued
            );
            assert!(
                fixture
                    .account
                    .list_active_outbox(fixture.connection, u32::MAX)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(
                remote.metadata_reads.lock().unwrap().is_empty(),
                "no update was dispatched"
            );
            assert_eq!(
                std::fs::read(fixture.root.join(&target)).unwrap(),
                preserved
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn local_ancestor_move_and_remote_child_change_resolve_in_their_own_namespaces() {
        use hfdrive_core::reconcile::{
            CatalogView, LocalActionKind, LocalChange, LocalIntent, LocalOrigin,
        };
        let fixture = connection_fixture().await;
        let base_revision = OperationId::new();
        let remote_op = OperationId::new();
        let local_op = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        // Base: `work/draft/notes.txt`. The local edit moves the top ancestor
        // `work` -> `archive`; the remote round renames the middle directory
        // and publishes new content for the leaf.
        let work = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "work",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let draft = item_record(
            ItemId::new(),
            Some(work.item_id),
            "draft",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let notes = item_record(
            ItemId::new(),
            Some(draft.item_id),
            "notes.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        let moved_draft = ItemRecord {
            name: "draft-2026".to_owned(),
            item_revision: remote_op,
            content_operation: remote_op,
            location_operation: remote_op,
            ..draft.clone()
        };
        let updated = ItemRecord {
            content_version_id: Some(VersionId::new()),
            item_revision: remote_op,
            content_operation: remote_op,
            location_operation: remote_op,
            ..notes.clone()
        };
        let intents = vec![LocalIntent {
            operation_id: local_op,
            item_id: work.item_id,
            origin: LocalOrigin::LocalEdit,
            observed_generation: 1,
            change: LocalChange::Move {
                parent_id: fixture.root_item,
                name: "archive".to_owned(),
            },
        }];
        let base = CatalogView::new(vec![
            item_state(&root),
            item_state(&work),
            item_state(&draft),
            item_state(&notes),
        ])
        .unwrap();
        let remote_view = CatalogView::new(vec![
            item_state(&root),
            item_state(&work),
            item_state(&moved_draft),
            item_state(&updated),
        ])
        .unwrap();
        let sources = PlanSources {
            base: Arc::new(base),
            remote: Arc::new(remote_view),
            intents,
        };
        let planned = plan::plan_round(
            &fixture.account,
            fixture.connection,
            fixture.workspace,
            ReconcileMode::Writable,
            &sources,
        )
        .await
        .unwrap();
        let update = planned
            .plan
            .local_actions
            .iter()
            .find(|action| {
                action.action == LocalActionKind::UpdatePlaceholder
                    && action.item_id == notes.item_id
            })
            .expect("the remote content change materializes locally");

        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let facts = bind_action_facts(&ctx, &planned.plan, &sources)
            .await
            .unwrap();
        let fact = &facts[&update.action_id];
        // The source resolves its ancestors in the base overlaid with the
        // local intents: the locally moved top ancestor is already `archive`
        // (the base alone knows only `work`) and the middle directory keeps
        // its base spelling `draft`. The target resolves its ancestors in the
        // remote view overlaid with the plan's target operations: the middle
        // directory is `draft-2026` and the top ancestor is `archive` because
        // the planned move operation published it (the remote view alone
        // still knows `work`).
        assert_eq!(
            fact.source_path.as_ref().unwrap(),
            &rel(&["archive", "draft", "notes.txt"])
        );
        assert_eq!(
            fact.target_path.as_ref().unwrap(),
            &rel(&["archive", "draft-2026", "notes.txt"])
        );
        assert_ne!(fact.source_path, fact.target_path);
        // The remote directory rename materializes the same way: its source
        // ancestor comes from the intent overlay, its target ancestor from
        // the planned target operations.
        let rename = planned
            .plan
            .local_actions
            .iter()
            .find(|action| {
                action.action == LocalActionKind::Rename && action.item_id == draft.item_id
            })
            .expect("the remote directory rename applies locally");
        let rename_fact = &facts[&rename.action_id];
        assert_eq!(
            rename_fact.source_path.as_ref().unwrap(),
            &rel(&["archive", "draft"])
        );
        assert_eq!(
            rename_fact.target_path.as_ref().unwrap(),
            &rel(&["archive", "draft-2026"])
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn target_path_resolves_through_planned_target_operations() {
        use hfdrive_core::reconcile::{CatalogView, LocalActionKind, RemoteOp};
        let fixture = connection_fixture().await;
        let base_revision = OperationId::new();
        let recover_op = OperationId::new();
        let root = item_record(
            fixture.root_item,
            None,
            "",
            ItemKind::Directory,
            None,
            base_revision,
        );
        let report = item_record(
            ItemId::new(),
            Some(fixture.root_item),
            "report.txt",
            ItemKind::File,
            Some(VersionId::new()),
            base_revision,
        );
        // The plan itself creates the recovered directory and re-homes the
        // file into it: the target parent exists only among the planned
        // target operations, never in the committed remote view.
        let recovered = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(fixture.root_item),
            name: "Recovered (conflict 0000000000000000)".to_owned(),
            kind: ItemKind::Directory,
            item_revision: recover_op,
            content_version_id: None,
            deleted: false,
            content_operation: recover_op,
            location_operation: recover_op,
            deletion_operation: None,
        };
        let rehomed = ItemRecord {
            parent_id: Some(recovered.item_id),
            item_revision: recover_op,
            content_operation: recover_op,
            location_operation: recover_op,
            ..report.clone()
        };
        let base = CatalogView::new(vec![item_state(&root), item_state(&report)]).unwrap();
        let remote_view = CatalogView::new(vec![item_state(&root), item_state(&report)]).unwrap();
        let sources = PlanSources {
            base: Arc::new(base),
            remote: Arc::new(remote_view),
            intents: Vec::new(),
        };
        let plan = ReconcilePlan {
            workspace_id: fixture.workspace,
            mode: ReconcileMode::Writable,
            remote_ops: vec![
                RemoteOp {
                    record: recovered.clone(),
                    change: format::ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: rehomed.clone(),
                    change: format::ChangeKind::Location,
                    old_revision: Some(report.item_revision),
                },
            ],
            versions: Vec::new(),
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: vec![hfdrive_core::reconcile::LocalAction {
                action_id: ActionId::new(),
                item_id: report.item_id,
                action: LocalActionKind::Rename,
                expected: Some(item_state(&report)),
                target: Some(item_state(&rehomed)),
                local_alias: None,
            }],
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        };
        let remote = HeadOnlyRemote::default();
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let ctx = round_context(&fixture, &remote, &scheduler, &cancel, &echo);
        let facts = bind_action_facts(&ctx, &plan, &sources).await.unwrap();
        let fact = &facts[&plan.local_actions[0].action_id];
        assert_eq!(fact.source_path.as_ref().unwrap(), &rel(&["report.txt"]));
        assert_eq!(
            fact.target_path.as_ref().unwrap(),
            &rel(&["Recovered (conflict 0000000000000000)", "report.txt"]),
            "the target parent comes from the planned target operations"
        );
        assert_ne!(fact.source_path, fact.target_path);
        fixture.state.close().await.unwrap();
    }
}
