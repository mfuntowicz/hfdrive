//! The per-connection runtime: observation -> intent -> capture/upload ->
//! publication -> guarded local apply, plus the parent-facing control plane
//! (pause/resume, pin, free space, selective sync, retry, recovery).
//!
//! Durability rules enforced by the loop:
//!
//! * every local observation persists its generation and its outbox intent
//!   **before** any capture or network effect; provider-applied changes are
//!   absorbed by the echo filter and never become intents;
//! * superseded uploads never clear newer edits: completion is generation
//!   guarded and a `CompletedWithNewerGeneration` result schedules the next
//!   intent;
//! * pause stops new remote scheduling but keeps observation and durable
//!   intent; resume revalidates capabilities before dispatch; read-only
//!   connections never upload or mutate remotely and keep local edits
//!   recoverable;
//! * remote `HEAD` invalidations (SSE/polling owned by `remote_watch`) and
//!   local invalidations (watcher overflow, USN reset) only wake the loop —
//!   every decision re-reads durable state.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::stream::{FuturesUnordered, StreamExt};

use hfdrive_core::ids::{
    ActionId, ConnectionId, DeviceId, ItemId, OperationId, UploadId, VersionId, WorkspaceId,
};
use hfdrive_core::reconcile::ReconcileMode;
use hfdrive_state::{AccountStore, LocalActionState, ObservationFlags, OutboxEntry, OutboxState};
use hfdrive_windows::filesystem::volume::{FileState, query_file_state};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::scheduler::Scheduler;
use crate::sync::observe::{
    Classification, EchoTable, LocalObserver, ObserverConfig, PendingRemovals,
    classify_observation, resolve_item,
};
use crate::sync::outbox::{
    IntentKind, PendingContent, PhaseStep, SyncIntent, allows_remote_dispatch, display_timestamp,
    intent_entry, next_step, parse_intent,
};
use crate::sync::plan::PlanCache;
use crate::sync::publish::{PublishError, RoundContext, RoundOutcome, run_round, upload_entry};
use crate::sync::remote::RemoteOps;

/// Per-connection runtime configuration.
pub struct ConnectionConfig {
    pub connection_id: ConnectionId,
    pub workspace: WorkspaceId,
    pub root_item_id: ItemId,
    pub device_id: DeviceId,
    pub root: PathBuf,
    pub staging_dir: PathBuf,
    pub recovery_dir: PathBuf,
    pub mode: hfdrive_state::ConnectionMode,
    /// Keep remote scheduling paused until the caller explicitly resumes.
    pub start_paused: bool,
}

/// Liveness of one connection's CFAPI runtime.
///
/// The status and reconnect paths must be able to tell a healthy active
/// runtime from a missing, cancelled or finished one: none of the latter are
/// synchronized, and none of them may be reported as if they were. Local data
/// is preserved in every state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RuntimeState {
    /// No CFAPI pump is attached: the root is not being driven.
    #[default]
    Missing,
    /// The connection's cancellation fired: the runtime is stopping or has
    /// stopped.
    Cancelled,
    /// The CFAPI pump ran to its end (or is draining): the sync root is no
    /// longer driven by this runtime.
    Finished,
    /// Callbacks are attached and the pump is running.
    Active,
}

impl RuntimeState {
    /// True only for a CFAPI runtime that is actually driving the root.
    pub fn is_active(self) -> bool {
        matches!(self, RuntimeState::Active)
    }

    /// Non-secret explanation for the status layer. None of these claim that
    /// local data was lost: state, registration and files are preserved.
    pub fn describe(self) -> &'static str {
        match self {
            RuntimeState::Active => "the local sync runtime is connected and running",
            RuntimeState::Missing => {
                "the local sync runtime is not connected; local files are preserved and reconnect resumes synchronization"
            }
            RuntimeState::Cancelled => {
                "the local sync runtime was stopped; local files are preserved and reconnect resumes synchronization"
            }
            RuntimeState::Finished => {
                "the local sync runtime ended; local files are preserved and reconnect resumes synchronization"
            }
        }
    }
}

/// A standing [`ConnectionHealth::last_error`] entry and the recovery class
/// that owns it. Recovery never crosses classes: exactly
/// [`HealthError::LocalDiscovery`] is cleared by the next successful local
/// discovery, and every other entry survives local scans until its own cause
/// recovers — completed remote evidence for a [`HealthError::Work`] failure,
/// an observed ordinary inventory for [`HealthError::InventoryUnstarted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthError {
    /// A local filesystem discovery or scan failure, including the startup
    /// sentinel. A successful local discovery clears this class and only this
    /// class; it never clears an independent failure.
    LocalDiscovery(String),
    /// An independent recorded work failure: a remote round, listing or
    /// publication failure, standing ordinary drift, or a runtime teardown
    /// failure. Preserved by local discovery and cleared only when its own
    /// cause recovers, so a quiet drive never loses it to a passing local scan.
    Work(String),
    /// The ordinary inventory walk ran but did not cover the whole tree. This
    /// is pending evidence, not a failed listing: the status layer projects
    /// it as ongoing full synchronization until a complete walk succeeds.
    InventoryIncomplete(String),
    /// The ordinary inventory is unstarted: no remote listing has been
    /// observed on this runtime, so remote changes are unknown until the
    /// first walk completes. This is pending evidence, not a failed or
    /// incomplete listing — no walk ever ran — and the status layer projects
    /// it with the existing unknown-evidence convention (`Busy`, never the
    /// failure code). It clears when a listing is first observed (and is
    /// replaced by the truthful failed/incomplete projection if that walk
    /// fails or stops early).
    InventoryUnstarted,
}

impl HealthError {
    /// The standing projection message of an unstarted ordinary inventory.
    /// Distinct from the incomplete-inventory message, which names a walk
    /// that actually ran without covering the tree.
    pub const INVENTORY_UNSTARTED: &str = "the ordinary inventory has not been observed yet: \
        remote changes are unknown until the first listing completes and local files are preserved";

    /// The non-secret message surfaced to the status layer.
    pub fn message(&self) -> &str {
        match self {
            Self::LocalDiscovery(message)
            | Self::Work(message)
            | Self::InventoryIncomplete(message) => message,
            Self::InventoryUnstarted => Self::INVENTORY_UNSTARTED,
        }
    }

    /// True for a recorded failure, false for pending-evidence states.
    pub fn is_failure(&self) -> bool {
        !matches!(
            self,
            Self::InventoryUnstarted | Self::InventoryIncomplete(_)
        )
    }
}

/// Durable capability + health state surfaced to the parent's status layer.
#[derive(Debug, Clone, Default)]
pub struct ConnectionHealth {
    pub paused: bool,
    pub writable: bool,
    pub pending_files: u32,
    pub dirty_files: u32,
    pub conflict_files: u32,
    /// A remote ordinary inventory walk ran without covering the whole tree:
    /// the pages the listing never returned are unknown. It is only ever set
    /// by a walk that actually ran and stays in the projection until a
    /// complete ordinary pass succeeds — zero known drift over partial pages
    /// never proves a synced tree. An inventory that never started is
    /// [`HealthError::InventoryUnstarted`] instead, never this flag.
    pub ordinary_incomplete: bool,
    /// Current ordinary evidence: true only after a publication round
    /// observed a complete ordinary inventory with zero known drift, zero
    /// outstanding exact manual Hub actions and zero exact-path issues. Round
    /// and listing failures, and every drift, manual-action, issue or
    /// incomplete-inventory outcome, leave it false. It is the evidence
    /// under which a completed local discovery may replace its own
    /// [`HealthError::LocalDiscovery`] error with nothing; without it the
    /// discovery instead projects [`HealthError::InventoryUnstarted`]. Since
    /// every non-local standing entry is written alongside either current
    /// evidence or this unstarted projection, an empty
    /// [`ConnectionHealth::last_error`] always implies current evidence — the
    /// status layer can never claim `UpToDate` without it.
    pub ordinary_current: bool,
    pub last_error: Option<HealthError>,
    /// The local discovery/observation evidence, stored **independently** of
    /// [`ConnectionHealth::last_error`]'s remote/work evidence. A local
    /// observation persistence failure is recorded here even while a work
    /// failure stands, and no remote recovery can clear it: only a successful
    /// local discovery does. A remote retry that recovers its own work error
    /// re-surfaces this entry instead of projecting a clean health while
    /// local discovery is still blocked.
    pub local_error: Option<HealthError>,
    /// The remote observation worker (SSE/poll) recorded a failure. The
    /// connection's own drive loop and CFAPI runtime are unaffected; remote
    /// reconciliation continues and the failure stays visible until a live
    /// watch proves itself again.
    pub watch_error: Option<WatchFailure>,
    /// Live CFAPI runtime liveness, folded in by
    /// [`ConnectionRuntime::health`]. A stale snapshot is never presented as
    /// an active runtime.
    pub runtime: RuntimeState,
}

/// A recorded remote-watch failure. Non-secret; kept in health so the status
/// layer can project it truthfully instead of claiming "up to date".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchFailure {
    /// A remote change was observed but could not be recorded durably. Its
    /// cursor was not acknowledged, so a reconnect replays it.
    Persistence,
    /// The change feed is unavailable (throttled, needs sign-in, denied,
    /// offline or transport failure). Independent polling keeps running.
    Stream(crate::remote_watch::WatchIssue),
}

impl WatchFailure {
    /// Non-secret explanation for the status layer. Never claims local data
    /// was lost: state, registration and files are preserved.
    pub fn describe(self) -> &'static str {
        match self {
            WatchFailure::Persistence => {
                "a remote change could not be recorded durably; it is replayed on reconnect and local files are preserved"
            }
            WatchFailure::Stream(crate::remote_watch::WatchIssue::RateLimited) => {
                "the remote service throttled change observation; independent polling continues"
            }
            WatchFailure::Stream(crate::remote_watch::WatchIssue::AuthRequired) => {
                "change observation requires sign-in; local files are preserved"
            }
            WatchFailure::Stream(crate::remote_watch::WatchIssue::PermissionDenied) => {
                "change observation was denied; local files are preserved"
            }
            WatchFailure::Stream(crate::remote_watch::WatchIssue::RemoteUnavailable) => {
                "the remote service is unavailable; independent polling continues and local files are preserved"
            }
            WatchFailure::Stream(crate::remote_watch::WatchIssue::Transport) => {
                "change observation transport failed; independent polling continues and local files are preserved"
            }
        }
    }
}

/// Engine → connection-runtime notifications for one connection's remote
/// watch worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchUpdate {
    /// A remote `HEAD` invalidation was durably recorded and acknowledged.
    /// A poll-sourced invalidation proves durable persistence again but says
    /// nothing about the event stream; an event/reset-sourced one proves the
    /// whole observation path.
    HeadInvalidated {
        source: crate::remote_watch::NoticeSource,
    },
    /// The remote watch worker recorded a failure. The connection's drive
    /// loop and CFAPI runtime are deliberately unaffected by a watch failure.
    WatchFailed(WatchFailure),
}

/// One running connection.
pub struct ConnectionRuntime<R: RemoteOps> {
    config: ConnectionConfig,
    state: AccountStore,
    remote: R,
    scheduler: Arc<Scheduler>,
    /// The provider-wide live-work registry this connection's CFAPI pump
    /// opens its in-flight spans in.
    activity: Arc<crate::sync::activity::ActivityRegistry>,
    cancel: CancellationToken,
    paused: watch::Sender<bool>,
    health: watch::Sender<ConnectionHealth>,
    echo: tokio::sync::Mutex<EchoTable>,
    /// Immutable planning views belong only to this runtime, never its replacement.
    plan_cache: PlanCache,
    pending_removals: tokio::sync::Mutex<PendingRemovals>,
    /// Serializes selective-sync transitions with observation classification
    /// and deletion inference. Acquired before the echo/pending-removal locks.
    selection: tokio::sync::Mutex<()>,
    #[cfg(test)]
    scan_deletion_gate: std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    /// Held across each drive round so quiescence can await exactly the
    /// in-flight dispatch instead of guessing at pause timing.
    dispatch: tokio::sync::Mutex<()>,
    /// The cancellation token of the round currently dispatching. Synchronous
    /// only for storing/taking the token; never held across an await. `pause`
    /// cancels it so a pause stops the upload or HEAD mutation already in
    /// flight, not merely the next round.
    active_round: std::sync::Mutex<Option<CancellationToken>>,
    pump: tokio::sync::Mutex<Option<PumpHandle>>,
    /// A finished pump's still-connected native handle after a transient
    /// failure. The next drain retries this exact handle before reporting.
    disconnect_retry: tokio::sync::Mutex<Option<hfdrive_windows::cfapi::CfConnection>>,
    /// Synchronous only for storing/taking the join handle; never held across
    /// an await. Disconnect joins this worker after cancelling its token.
    worker: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    disconnect_failure: tokio::sync::Mutex<Option<DisconnectError>>,
    observer: tokio::sync::Mutex<Option<LocalObserver>>,
    observation_tx:
        tokio::sync::Mutex<Option<mpsc::Sender<crate::sync::observe::ObservationBatch>>>,
    local_ready: AtomicBool,
    scan_requested: AtomicBool,
    persistence_failed: AtomicBool,
    reconcile_requested: AtomicBool,
}

/// The live CFAPI pump of one connected root. Stopping it cancels its work
/// (every request's worker observes the pump's child token), drains every
/// in-flight request worker to completion, and disconnects the sync root
/// while the callback context is still valid. The task's result is the
/// pump's [`crate::sync::cfapi_pump::PumpOutcome`]: a disconnect failure is
/// carried there and surfaced by [`ConnectionRuntime::disconnect`], never
/// reported as a successful disconnect.
pub struct PumpHandle {
    pub(crate) token: CancellationToken,
    pub(crate) task: tokio::task::JoinHandle<crate::sync::cfapi_pump::PumpOutcome>,
    /// Whether this pump is the connected CFAPI callback pipeline of a
    /// registered sync root ([`ConnectionRuntime::attach`]) or the
    /// liveness-only stand-in control-plane tests install
    /// ([`ConnectionRuntime::attach_pump_for_test`]). A Windows registration
    /// is only ever acquired or re-asserted for a connected root: a
    /// registered root whose pipeline is not connected makes the Cloud
    /// Files filter reject ordinary creates in its tree.
    pub(crate) connected_root: bool,
}

/// Why a pump did not disconnect its sync root cleanly. Surfaced by
/// [`ConnectionRuntime::disconnect`]; the connection is no longer driving
/// the root either way.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DisconnectError {
    /// `CfDisconnectSyncRoot` failed; `code` is the Windows error code
    /// (`u32::MAX` when the failure carries no code).
    #[error("CfDisconnectSyncRoot failed (code={code})")]
    Disconnect { code: u32 },
    /// A request worker terminated abnormally during the pump's lifetime;
    /// each affected request was completed truthfully by its guard.
    #[error("a fetch worker terminated abnormally")]
    WorkerPanicked,
    /// The pump task itself did not run to a result.
    #[error("the pump task did not complete")]
    PumpTaskFailed,
    /// The observation/scan/drive worker did not terminate normally.
    #[error("the connection drive worker did not complete")]
    DriveTaskFailed,
}

/// Why an unlink cannot proceed safely. `files` lists the affected paths so
/// the caller can name exactly what must be preserved or hydrated first.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{reason}")]
pub struct UnlinkBlocked {
    pub reason: &'static str,
    pub files: Vec<String>,
}

impl UnlinkBlocked {
    pub fn new(reason: &'static str) -> Self {
        Self {
            reason,
            files: Vec::new(),
        }
    }
}

/// Pure runtime-liveness classification for one connection's CFAPI pump.
///
/// Cancellation of the connection scope wins first (the runtime is stopping),
/// then a missing pump handle (never attached or already detached), then the
/// handle's own evidence: a cancelled token or a task that ran to completion
/// is not an active runtime. Local data is preserved in every state.
fn pump_liveness(connection_cancel: &CancellationToken, pump: Option<&PumpHandle>) -> RuntimeState {
    if connection_cancel.is_cancelled() {
        return RuntimeState::Cancelled;
    }
    let Some(handle) = pump else {
        return RuntimeState::Missing;
    };
    if handle.token.is_cancelled() || handle.task.is_finished() {
        RuntimeState::Finished
    } else {
        RuntimeState::Active
    }
}

impl<R: RemoteOps> ConnectionRuntime<R> {
    /// The connection's managed workspace identity.
    pub fn workspace_id(&self) -> WorkspaceId {
        self.config.workspace
    }

    /// The provider-wide scheduler (read permits + clean range cache).
    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    /// The connection's remote boundary (native + optional publication).
    pub fn remote(&self) -> &R {
        &self.remote
    }
}

/// True when one active outbox entry may be captured/uploaded by this pass.
/// Retry-parked entries (`NeedsUser`/`NeedsAuth`) and backoff entries whose
/// deadline has not arrived are excluded: recapturing them every pass would
/// spin on the same failure and could never make progress.
fn upload_pass_eligible(entry: &OutboxEntry, now: u64) -> bool {
    allows_remote_dispatch(entry, true, now)
        && matches!(
            entry.state,
            OutboxState::Observed | OutboxState::SnapshotReady
        )
        && matches!(
            next_step(entry, now),
            PhaseStep::Capture | PhaseStep::Upload
        )
}

/// A durable clean flag alone is not deletion-safety evidence. The current
/// placeholder must still be in sync and its USN must match the USN captured
/// with the observation; missing current evidence fails closed.
fn dirty_or_stale(
    observation: &hfdrive_state::LocalObservation,
    current_in_sync: bool,
    current_usn: Option<i64>,
) -> bool {
    let current_usn = current_usn.and_then(|usn| u64::try_from(usn).ok());
    observation.dirty
        || !current_in_sync
        || !matches!(
            (observation.observed_usn, current_usn),
            (Some(observed), Some(current)) if observed == current
        )
}

/// The live pump drives this runtime: hydration reads come from the remote
/// boundary, observations and preservation return to the durable pipeline.
impl<R: RemoteOps> crate::sync::cfapi_pump::PumpHost<R> for ConnectionRuntime<R> {
    fn remote(&self) -> &R {
        &self.remote
    }

    fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    fn activity(&self) -> &crate::sync::activity::ActivityRegistry {
        &self.activity
    }

    fn health_watch(&self) -> tokio::sync::watch::Receiver<ConnectionHealth> {
        self.health.subscribe()
    }

    fn root(&self) -> &std::path::Path {
        &self.config.root
    }

    fn status_file_path(&self) -> std::path::PathBuf {
        self.state
            .paths()
            .base()
            .join("shell")
            .join("sync-status")
            .join(format!("{}.json", self.config.connection_id))
    }

    fn connection_id(&self) -> ConnectionId {
        self.config.connection_id
    }

    fn workspace(&self) -> WorkspaceId {
        self.config.workspace
    }

    async fn observe(
        &self,
        observations: Vec<crate::sync::observe::RawObservation>,
    ) -> Result<(), ()> {
        // The single classification funnel: watcher batches and CFAPI
        // notifications both run through `ingest_observations`, which shares
        // the runtime's echo table and persists generations and intents
        // before any effect.
        let observed = self
            .ingest_observations(crate::sync::observe::ObservationBatch {
                observations,
                rescan_required: false,
            })
            .await;
        if observed.is_err() {
            self.persistence_failed.store(true, Ordering::Release);
        }
        observed
    }

    fn preserve_dirty(
        &self,
        relative_path: &std::path::Path,
    ) -> impl Future<Output = Result<(), &'static str>> + Send {
        let source = self.config.root.join(relative_path);
        let recovery = self.config.recovery_dir.clone();
        let label = relative_path.to_string_lossy().replace(['\\', '/'], "_");
        let display = relative_path.to_string_lossy().into_owned();
        async move {
            // Unique, metadata-checked, hash-verified recovery copy: a
            // colliding name never overwrites earlier preserved bytes and a
            // copy that cannot be verified never counts as preserved.
            crate::sync::recovery::preserve_item_bytes(&source, &recovery, &label, &display)
                .map(|_| ())
                .map_err(|error| match error {
                    crate::sync::recovery::RecoveryError::AreaUnavailable => {
                        "recovery area unavailable"
                    }
                    crate::sync::recovery::RecoveryError::SourceGone => "the source file is gone",
                    crate::sync::recovery::RecoveryError::SourceChanged => {
                        "the source changed while being preserved"
                    }
                    crate::sync::recovery::RecoveryError::Unreadable => {
                        "preserving dirty bytes failed"
                    }
                    crate::sync::recovery::RecoveryError::WriteFailed => {
                        "preserving dirty bytes failed"
                    }
                    crate::sync::recovery::RecoveryError::DigestMismatch => {
                        "the recovery copy does not match the source bytes"
                    }
                })
        }
    }

    fn resolve(&self, components: &[String]) -> impl Future<Output = Option<ItemId>> + Send {
        let state = self.state.clone();
        let connection = self.config.connection_id;
        let root_item_id = self.config.root_item_id;
        let components = components.to_vec();
        async move { resolve_item(&state, connection, root_item_id, &components).await }
    }

    fn children(
        &self,
        parent: Option<ItemId>,
    ) -> impl Future<Output = Option<Vec<crate::sync::cfapi_pump::PumpChild>>> + Send {
        let state = self.state.clone();
        let connection = self.config.connection_id;
        async move {
            let rows = state.list_children(connection, parent, false).await.ok()?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let (sha256, size) = crate::sync::plan::registry_digest(&row);
                let _ = sha256;
                out.push(crate::sync::cfapi_pump::PumpChild {
                    item_id: row.item_id,
                    name: row.name.clone(),
                    is_directory: matches!(row.kind, hfdrive_state::ItemKind::Directory),
                    version: row.content_version_id,
                    size: size.unwrap_or(0),
                    modified_at_100ns: registry_mtime_100ns(&row),
                });
            }
            Some(out)
        }
    }

    fn is_dirty(&self, item_id: ItemId) -> impl Future<Output = bool> + Send {
        let state = self.state.clone();
        let connection = self.config.connection_id;
        let root = self.config.root.clone();
        async move {
            let observation = match state.observation(connection, item_id).await {
                Ok(Some(observation)) => observation,
                // A missing observation or cleanliness query is never proof
                // that destructive deletion may proceed without preservation.
                Ok(None) | Err(_) => return true,
            };
            let Some(path) = registry_path(&state, connection, item_id).await else {
                return true;
            };
            let Ok(live) = query_file_state(&root.join(path)) else {
                return true;
            };
            let current_in_sync = hfdrive_windows::filesystem::volume::placeholder_state(
                live.identity.attributes,
                live.identity.reparse_tag,
            )
            .is_in_sync();
            dirty_or_stale(&observation, current_in_sync, live.usn)
        }
    }

    fn void_delete_intents_for_present_items(&self) -> impl Future<Output = ()> + Send {
        let state = self.state.clone();
        let connection = self.config.connection_id;
        let root = self.config.root.clone();
        let persistence_failed = &self.persistence_failed;
        async move {
            let fail = || persistence_failed.store(true, Ordering::Release);
            let entries = match state.list_outbox(connection, None, u32::MAX).await {
                Ok(entries) => entries,
                Err(_) => {
                    fail();
                    return;
                }
            };
            for entry in entries {
                if !matches!(
                    entry.state,
                    OutboxState::Observed | OutboxState::Published | OutboxState::LocalApplyPending
                ) {
                    continue;
                }
                let intent = match parse_intent(&entry) {
                    Ok(intent) => intent,
                    Err(_) => {
                        fail();
                        continue;
                    }
                };
                if !matches!(intent, SyncIntent::Delete { .. }) {
                    continue;
                }
                let Some(path) = registry_path(&state, connection, intent.item_id()).await else {
                    fail();
                    continue;
                };
                match root.join(&path).symlink_metadata() {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        fail();
                        continue;
                    }
                }
                // The delete was abandoned: a dedicated state operation
                // validates the delete intent and closes it with the normal
                // generation guard. No remote tombstone or fabricated CAS
                // evidence is produced, and every failure remains retryable.
                if state
                    .complete_abandoned_delete(connection, entry.operation_id)
                    .await
                    .is_err()
                {
                    fail();
                }
            }
        }
    }
}

/// Display-only modification time of a registry row (RFC 3339 in
/// `metadata_json.modified_at`), converted back to Windows 100ns units.
fn registry_mtime_100ns(item: &hfdrive_state::ItemRecord) -> i64 {
    let stamp = item
        .metadata_json
        .get("modified_at")
        .and_then(|value| value.as_str())
        .unwrap_or("1970-01-01T00:00:00Z");
    let _ = stamp;
    // Display metadata is provenance only; placeholder timestamps use the
    // canonical epoch reference when the RFC 3339 string is absent or
    // unparsable. Parsed values are re-derived below.
    parse_rfc3339_whole_seconds(stamp).unwrap_or(116_444_736_000_000_000)
}

/// Parses a canonical whole-second RFC 3339 UTC timestamp to Windows 100ns
/// units since 1601. Bounded and allocation-free.
fn parse_rfc3339_whole_seconds(value: &str) -> Option<i64> {
    if value.len() != 20 || !hfdrive_core::format::is_canonical_timestamp(value) {
        return None;
    }
    let digits =
        |range: std::ops::Range<usize>| -> Option<i64> { value.get(range)?.parse::<i64>().ok() };
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    // Days from 1970-01-01, civil calendar (Howard Hinnant's algorithm).
    let (y, m) = if month <= 2 {
        (year - 1, month + 12)
    } else {
        (year, month)
    };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m - 3) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let unix_seconds = days * 86_400 + hour * 3_600 + minute * 60 + second;
    unix_seconds
        .checked_mul(10_000_000)
        .and_then(|value| value.checked_add(116_444_736_000_000_000))
}

/// Scans inspect current facts without consuming queued watcher/CFAPI echoes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ObservationSource {
    Notification,
    Scan,
}

impl<R: RemoteOps> ConnectionRuntime<R> {
    /// Builds the runtime and starts its worker loop. `notifications` carries
    /// the connection's remote-watch updates (durably recorded `HEAD`
    /// invalidations and watch failures) and wakes the loop. The runtime owns
    /// its directory watcher for its whole lifetime.
    pub fn start(
        config: ConnectionConfig,
        state: AccountStore,
        remote: R,
        scheduler: Arc<Scheduler>,
        activity: Arc<crate::sync::activity::ActivityRegistry>,
        cancel: CancellationToken,
        mut notifications: mpsc::Receiver<WatchUpdate>,
    ) -> Arc<Self> {
        // Engine connect explicitly resumes after durable pause state is
        // loaded, so a restored connection cannot dispatch during startup.
        let (paused_tx, _) = watch::channel(true);
        let (health_tx, _) = watch::channel(ConnectionHealth {
            last_error: Some(HealthError::LocalDiscovery(
                Self::LOCAL_DISCOVERY_STARTING.to_owned(),
            )),
            ..ConnectionHealth::default()
        });
        let (observation_tx, mut observation_rx) =
            mpsc::channel::<crate::sync::observe::ObservationBatch>(64);
        let runtime = Arc::new(Self {
            config,
            state,
            remote,
            scheduler,
            activity,
            cancel: cancel.clone(),
            paused: paused_tx,
            health: health_tx,
            echo: tokio::sync::Mutex::new(EchoTable::default()),
            plan_cache: PlanCache::default(),
            pending_removals: tokio::sync::Mutex::new(PendingRemovals::default()),
            selection: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            scan_deletion_gate: std::sync::Mutex::new(None),
            dispatch: tokio::sync::Mutex::new(()),
            active_round: std::sync::Mutex::new(None),
            pump: tokio::sync::Mutex::new(None),
            disconnect_retry: tokio::sync::Mutex::new(None),
            worker: std::sync::Mutex::new(None),
            disconnect_failure: tokio::sync::Mutex::new(None),
            observer: tokio::sync::Mutex::new(None),
            observation_tx: tokio::sync::Mutex::new(Some(observation_tx)),
            local_ready: AtomicBool::new(false),
            scan_requested: AtomicBool::new(true),
            persistence_failed: AtomicBool::new(false),
            reconcile_requested: AtomicBool::new(true),
        });

        // Worker loop.
        let worker = runtime.clone();
        let worker_cancel = cancel.clone();
        let worker_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut notifications_open = true;
            let mut observations_open = true;
            let mut next_scan = tokio::time::Instant::now();
            loop {
                let mut wake = false;
                tokio::select! {
                    _ = worker_cancel.cancelled() => break,
                    notification = notifications.recv(), if notifications_open => {
                        match notification {
                            None => notifications_open = false,
                            Some(update) => {
                                worker.note_watch_update(update);
                                wake = true;
                            }
                        }
                    }
                    batch = observation_rx.recv(), if observations_open => {
                        match batch {
                            Some(batch) => {
                                let _ = worker.ingest_observations(batch).await;
                            }
                            None => {
                                observations_open = false;
                                if !worker_cancel.is_cancelled() {
                                    worker.local_failure("Local file observation stopped; reconnect the drive");
                                }
                            }
                        }
                        wake = true;
                    }
                    _ = interval.tick() => { wake = true; }
                }
                if !wake {
                    continue;
                }
                let observing = worker
                    .observer
                    .lock()
                    .await
                    .as_ref()
                    .is_some_and(LocalObserver::is_running);
                if observing
                    && (worker.scan_requested.swap(false, Ordering::AcqRel)
                        || tokio::time::Instant::now() >= next_scan)
                {
                    worker.scan_local().await;
                    next_scan = tokio::time::Instant::now() + crate::sync::observe::SCAN_INTERVAL;
                }
                if !worker.local_ready.load(Ordering::Acquire) {
                    continue;
                }
                if *worker.paused.borrow() {
                    worker.refresh_health().await;
                    continue;
                }
                worker.drive().await;
            }
        });
        *runtime
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(worker_task);
        runtime
    }

    /// The connection identity.
    pub fn connection_id(&self) -> ConnectionId {
        self.config.connection_id
    }

    /// The connection's durable account handle key.
    pub fn account_key(&self) -> hfdrive_core::ids::AccountKey {
        self.state.account_key()
    }

    /// The connection's local sync root.
    pub fn root(&self) -> &Path {
        &self.config.root
    }

    /// Attaches the connected CFAPI callback pipeline and starts the live
    /// hydration pump: `FETCH_DATA` is served from each placeholder's exact
    /// immutable version, `FETCH_PLACEHOLDERS` from the durable registry, and
    /// rename/delete notifications are persisted before acknowledgement.
    pub async fn attach(self: &Arc<Self>, connected: crate::sync::registry::ConnectedRoot) {
        let crate::sync::registry::ConnectedRoot {
            connection,
            streams,
        } = connected;
        let token = self.cancel.child_token();
        let host = self.clone();
        let pump_cancel = token.clone();
        let task = tokio::spawn(async move {
            crate::sync::cfapi_pump::run_pump(host, connection, streams, pump_cancel).await
        });
        *self.pump.lock().await = Some(PumpHandle {
            token,
            task,
            connected_root: true,
        });
        self.start_observer().await;
    }

    /// Supplies only the liveness evidence needed by control-plane tests;
    /// no sync root, observer, or remote operation is installed. The handle
    /// reports no connected sync root, so no control request can acquire a
    /// Windows registration for this runtime's root.
    #[cfg(test)]
    pub(crate) async fn attach_pump_for_test(self: &Arc<Self>) {
        let token = self.cancel.child_token();
        let cancelled = token.clone();
        let task = tokio::spawn(async move {
            cancelled.cancelled().await;
            crate::sync::cfapi_pump::PumpOutcome {
                disconnect: Ok(()),
                worker_panicked: false,
                retry: None,
            }
        });
        *self.pump.lock().await = Some(PumpHandle {
            token,
            task,
            connected_root: false,
        });
    }

    /// Freezes the worker-produced health snapshot at the current pause value
    /// while leaving the pump live. A following resume must read the channel,
    /// not this deliberately stale snapshot.
    #[cfg(test)]
    pub(crate) fn freeze_health_for_test(&self) {
        if let Some(worker) = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            worker.abort();
        }
        self.health.send_modify(|health| {
            health.paused = *self.paused.borrow();
        });
    }

    async fn start_observer(&self) {
        let Some(sender) = self.observation_tx.lock().await.take() else {
            return;
        };
        match LocalObserver::start(
            ObserverConfig {
                root: self.config.root.clone(),
                coalesce: crate::sync::observe::COALESCE_WINDOW,
            },
            self.cancel.child_token(),
            sender,
        )
        .await
        {
            Ok(observer) => {
                *self.observer.lock().await = Some(observer);
            }
            Err(_) => self
                .local_failure("Local file observation could not start; local files are preserved"),
        }
    }

    /// Stops the live pump: cancellation marks its workers, every in-flight
    /// request is drained to completion (each accepted request reaches its
    /// terminal outcome), and the sync root is disconnected exactly once
    /// while the callback context is still valid. Registration, state and
    /// data are retained. Idempotent: a second call has no pump left and
    /// succeeds.
    ///
    /// Returns [`DisconnectError`] when the disconnect failed or a worker
    /// terminated abnormally; callers (engine drain/unlink) decide whether to
    /// continue their remaining cleanup, but must not report a successful
    /// disconnect when this returns an error.
    pub async fn disconnect(&self) -> Result<(), DisconnectError> {
        let previous = self.disconnect_failure.lock().await.clone();
        let mut retry = self.disconnect_retry.lock().await.take();
        let retried_previous_native =
            matches!(&previous, Some(DisconnectError::Disconnect { .. })) && retry.is_some();
        // This also covers the no-pump recovery path: the drive worker must
        // not retain an Arc and continue scans or uploads after disconnect.
        self.cancel.cancel();
        if let Some(observer) = self.observer.lock().await.take() {
            observer.shutdown().await;
        }
        // A previous native failure retained its exact callback context. Try
        // that handle before deciding whether the cached error still holds.
        let retry_result = if let Some(connection) = retry.as_mut() {
            let status_path = self
                .state
                .paths()
                .base()
                .join("shell")
                .join("sync-status")
                .join(format!("{}.json", self.config.connection_id));
            // Native provider status lives only as long as the connection.
            let _ = connection.update_sync_provider_status(
                hfdrive_windows::cfapi::SyncProviderStatus::Disconnected,
            );
            match connection.disconnect() {
                Ok(()) => {
                    let _ = crate::sync::cfapi_pump::write_status_file(
                        &status_path,
                        &self.config.root,
                        hfdrive_windows::cfapi::SyncProviderStatus::Disconnected,
                    );
                    retry = None;
                    Ok(())
                }
                Err(hfdrive_windows::cfapi::CfError::Win32 { code, .. }) => {
                    let _ = connection.update_sync_provider_status(
                        hfdrive_windows::cfapi::SyncProviderStatus::Error,
                    );
                    let _ = crate::sync::cfapi_pump::write_status_file(
                        &status_path,
                        &self.config.root,
                        hfdrive_windows::cfapi::SyncProviderStatus::Error,
                    );
                    Err(DisconnectError::Disconnect { code })
                }
                Err(_) => {
                    let _ = connection.update_sync_provider_status(
                        hfdrive_windows::cfapi::SyncProviderStatus::Error,
                    );
                    let _ = crate::sync::cfapi_pump::write_status_file(
                        &status_path,
                        &self.config.root,
                        hfdrive_windows::cfapi::SyncProviderStatus::Error,
                    );
                    Err(DisconnectError::Disconnect { code: u32::MAX })
                }
            }
        } else {
            Ok(())
        };
        // Take handles and release their mutexes before awaiting either join.
        let pump_result = if let Some(handle) = self.pump.lock().await.take() {
            handle.token.cancel();
            match handle.task.await {
                Ok(outcome) => {
                    if outcome.retry.is_some() {
                        assert!(retry.is_none(), "one runtime has one native retry handle");
                        retry = outcome.retry;
                    }
                    match (outcome.disconnect, outcome.worker_panicked) {
                        (Err(code), _) => Err(DisconnectError::Disconnect { code }),
                        (Ok(()), true) => Err(DisconnectError::WorkerPanicked),
                        (Ok(()), false) => Ok(()),
                    }
                }
                Err(error) => {
                    tracing::error!(%error, "pump task did not complete");
                    Err(DisconnectError::PumpTaskFailed)
                }
            }
        } else {
            Ok(())
        };
        *self.disconnect_retry.lock().await = retry;
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let worker_result = if let Some(task) = worker {
            match task.await {
                Ok(()) => Ok(()),
                Err(error) => {
                    tracing::error!(%error, "connection drive worker did not complete");
                    Err(DisconnectError::DriveTaskFailed)
                }
            }
        } else {
            Ok(())
        };
        let result = match previous {
            Some(DisconnectError::Disconnect { .. })
                if retried_previous_native && retry_result.is_ok() =>
            {
                worker_result
            }
            Some(error) => Err(error),
            None => retry_result.and(pump_result).and(worker_result),
        };
        *self.disconnect_failure.lock().await = result.clone().err();
        if let Err(error) = &result {
            self.health.send_modify(|health| {
                health.last_error = Some(HealthError::Work(error.to_string()));
            });
        }
        result
    }

    /// Preserves one dirty local file to the durable recovery area before a
    /// destructive local action. The source is left untouched; the copy is
    /// unique, metadata-checked and hash-verified.
    fn export_dirty_bytes(
        &self,
        root: &std::path::Path,
        relative_path: &std::path::Path,
    ) -> Result<(), &'static str> {
        let source = root.join(relative_path);
        let label = relative_path.to_string_lossy().replace(['\\', '/'], "_");
        let display = relative_path.to_string_lossy().into_owned();
        crate::sync::recovery::preserve_item_bytes(
            &source,
            &self.config.recovery_dir,
            &label,
            &display,
        )
        .map(|_| ())
        .map_err(|error| match error {
            crate::sync::recovery::RecoveryError::AreaUnavailable => "recovery area unavailable",
            crate::sync::recovery::RecoveryError::SourceGone => "the source file is gone",
            crate::sync::recovery::RecoveryError::SourceChanged => {
                "the source changed while being preserved"
            }
            crate::sync::recovery::RecoveryError::Unreadable => {
                "the source could not be read for preservation"
            }
            crate::sync::recovery::RecoveryError::WriteFailed => "exporting dirty bytes failed",
            crate::sync::recovery::RecoveryError::DigestMismatch => {
                "the recovery copy does not match the source bytes"
            }
        })
    }

    /// True when the recovery area exists or can be created: without it no
    /// dirty content can be preserved before a destructive action.
    pub fn recovery_area_ready(&self) -> bool {
        std::fs::create_dir_all(&self.config.recovery_dir).is_ok()
    }

    /// Stops live filesystem observation (watcher, USN catch-up and scan
    /// scheduling) before any provider-driven deletion. Provider deletions
    /// after this point can never become remote delete intents: the watcher
    /// that would observe them is already shut down and joined.
    pub(crate) async fn stop_observation(&self) {
        if let Some(observer) = self.observer.lock().await.take() {
            observer.shutdown().await;
        }
    }

    /// Preserves dirty local bytes before a lossy removal as unique,
    /// metadata-checked, hash-verified recovery copies in the recovery area
    /// outside every sync root. Returns the paths of every file that held
    /// unsynchronized content (all of them now preserved); a preservation
    /// failure is a block naming the file, never a silent skip.
    pub(crate) async fn preserve_dirty_before_removal(
        &self,
        root: &std::path::Path,
    ) -> Result<Vec<String>, UnlinkBlocked> {
        let mut preserved = Vec::new();
        let items = self
            .state
            .list_all_items(self.config.connection_id, true)
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?;
        for item in items {
            if item.deleted {
                continue;
            }
            let Some(path) =
                registry_path(&self.state, self.config.connection_id, item.item_id).await
            else {
                return Err(UnlinkBlocked::new("durable state is unavailable"));
            };
            let dirty = match self
                .state
                .observation(self.config.connection_id, item.item_id)
                .await
            {
                Ok(Some(observation)) => observation.dirty,
                Ok(None) => false,
                Err(_) => return Err(UnlinkBlocked::new("durable state is unavailable")),
            };
            if !dirty {
                continue;
            }
            if self.export_dirty_bytes(root, &path).is_err() {
                return Err(UnlinkBlocked {
                    reason: "unsynchronized content could not be exported",
                    files: vec![path.to_string_lossy().into_owned()],
                });
            }
            preserved.push(path.to_string_lossy().into_owned());
        }
        // Interrupted local actions may still carry unpreserved source bytes.
        let actions = self
            .state
            .list_local_actions(self.config.connection_id, Some(LocalActionState::Pending))
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?;
        for action in actions {
            if let Some(source) = &action.source_path {
                if self.export_dirty_bytes(root, source).is_err() {
                    return Err(UnlinkBlocked {
                        reason: "unsynchronized content could not be exported",
                        files: vec![source.to_string_lossy().into_owned()],
                    });
                }
                preserved.push(source.to_string_lossy().into_owned());
            }
        }
        Ok(preserved)
    }

    /// Abandons the reviewed clean zero-residency placeholders of a lossy
    /// removal. Every deletion is re-guarded immediately before it runs:
    ///
    /// 1. **live inspection**: the entry's current metadata must be readable;
    /// 2. **execution-time cleanliness**: the pure rule
    ///    [`crate::sync::engine::abandonable`] is re-applied to the live
    ///    entry's facts — partial residency, durable dirty state or an
    ///    unresolved conflict **now** means the entry is preserved untouched;
    /// 3. **HFDR ownership**: the entry must still be this connection's
    ///    placeholder — the inline identity must decode for this workspace
    ///    and agree with the registry item and content version;
    /// 4. **exact identity**: NTFS volume serial, 128-bit file id, size and
    ///    last-write time must match the reviewed plan entry exactly;
    /// 5. **zero residency**: `CfGetPlaceholderRangeInfo` must report
    ///    `resident_bytes == 0` — a partially hydrated entry is never deleted;
    /// 6. **shape**: files are removed with `remove_file`, directories with
    ///    `remove_dir` — deepest first, never `remove_dir_all`.
    ///
    /// Any refusal blocks the unlink naming the entry; the plan's
    /// `partial_files == 0` precondition is additionally re-checked here.
    pub(crate) async fn abandon_unavailable(
        &self,
        root: &std::path::Path,
        plan: &crate::sync::engine::UnlinkPlan,
        plan_current: bool,
    ) -> Result<(), UnlinkBlocked> {
        if plan.partial_files > 0 {
            return Err(UnlinkBlocked::new(
                "partially resident files cannot be abandoned; hydrate, export or resolve them first",
            ));
        }
        // Execution-time conflict evidence, collected once: an entry whose
        // conflict is still unresolved is never deleted.
        let mut conflicted: std::collections::BTreeSet<ItemId> = std::collections::BTreeSet::new();
        for conflict in self
            .state
            .list_conflicts(self.config.connection_id)
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?
        {
            if conflict.resolution_state == hfdrive_state::ConflictResolution::Unresolved {
                conflicted.insert(conflict.item_id);
            }
        }
        // Deepest entries first: children before their directories.
        let mut order: Vec<&crate::sync::engine::UnlinkFile> = plan.abandon.iter().collect();
        order.sort_by(|a, b| {
            b.path
                .components()
                .count()
                .cmp(&a.path.components().count())
                .then_with(|| a.path.cmp(&b.path))
        });
        for file in order {
            let absolute = root.join(&file.path);
            let display = file.path.to_string_lossy().into_owned();
            let blocked = |reason: &'static str| UnlinkBlocked {
                reason,
                files: vec![display.clone()],
            };
            // 1. Live inspection first; a missing entry is decided by the
            //    pure rule (idempotent only while the reviewed plan is
            //    current), never assumed to be success by a failed query.
            let live = match query_file_state(&absolute) {
                Ok(live) => live,
                Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => {
                    // Already in its end state: deleted or never present.
                    match crate::sync::engine::abandon_delete_verdict(None, file, plan_current) {
                        crate::sync::engine::AbandonVerdict::AlreadyGone => continue,
                        crate::sync::engine::AbandonVerdict::Proceed => {
                            return Err(blocked(
                                "the entry vanished before deletion; prepare a fresh preview",
                            ));
                        }
                        crate::sync::engine::AbandonVerdict::Preserve(reason) => {
                            return Err(blocked(reason));
                        }
                    }
                }
                Err(_) => return Err(blocked("the entry cannot be inspected")),
            };
            // 2. Execution-time state cleanliness, decided before any
            //    ownership question: dirty or conflicted content is never
            //    deleted whatever its shape, and partial residency blocks the
            //    same way. The pure rule decides; the preserve verdict names
            //    why the entry is kept.
            let placeholder = hfdrive_windows::filesystem::volume::placeholder_state(
                live.identity.attributes,
                live.identity.reparse_tag,
            );
            let partial_state = live.size > 0
                && live.identity.may_not_be_materialized()
                && placeholder.is_partially_on_disk();
            let dirty = match self
                .state
                .observation(self.config.connection_id, file.item_id)
                .await
            {
                Ok(Some(observation)) => observation.dirty,
                Ok(None) => false,
                Err(_) => return Err(blocked("durable state is unavailable")),
            };
            if !crate::sync::engine::abandonable(
                partial_state,
                dirty,
                conflicted.contains(&file.item_id),
            ) {
                return Err(blocked(
                    "the entry is no longer clean and zero-residency at execution time; it is preserved untouched",
                ));
            }
            // 3. HFDR ownership and registry agreement — required before any
            //    reversion or abandonment; NTFS identity alone is not enough.
            match hfdrive_windows::cfapi::read_placeholder_identity(
                &absolute,
                Some(self.config.workspace),
            ) {
                Ok(Some(identity))
                    if identity.item == file.item_id && identity.version == file.version_id => {}
                Ok(Some(_)) | Ok(None) => {
                    return Err(blocked(
                        "the entry is no longer this connection's placeholder; it is preserved untouched",
                    ));
                }
                Err(_) => {
                    return Err(blocked(
                        "the entry cannot be verified as this connection's placeholder; it is preserved untouched",
                    ));
                }
            }
            // 4. Real range evidence, never recall attributes alone: zero
            //    residency is proven by `resident_bytes == 0` inside the rule,
            //    and partial residency is the same range fact.
            let resident = hfdrive_windows::cfapi::ops::resident_bytes(&absolute, live.size)
                .map_err(|_| blocked("the entry's residency cannot be inspected"))?;
            let partial = live.size > 0
                && placeholder.is_placeholder()
                && resident > 0
                && resident < live.size;
            // 5. The pure guarded-deletion rule: identity/size/mtime match,
            //    clean (not partial/dirty/conflicted) and `resident == 0`.
            let facts = crate::sync::engine::AbandonLiveFacts {
                volume_serial_number: live.identity.volume_serial_number,
                file_id: live.identity.file_id,
                size: live.size,
                last_write_time_100ns: live.last_write_time_100ns,
                resident_bytes: resident,
                partial,
                dirty,
                conflicted: conflicted.contains(&file.item_id),
            };
            match crate::sync::engine::abandon_delete_verdict(Some(facts), file, plan_current) {
                crate::sync::engine::AbandonVerdict::Proceed => {}
                crate::sync::engine::AbandonVerdict::AlreadyGone => continue,
                crate::sync::engine::AbandonVerdict::Preserve(reason) => {
                    return Err(blocked(reason));
                }
            }
            // 6. Verify and delete the exact same open object. The handle
            // denies write/delete sharing, and every identity/HFDR/residency
            // check above is repeated through it before deletion is marked.
            let identity = match file.version_id {
                Some(version) => hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                    self.config.workspace,
                    file.item_id,
                    version,
                ),
                None => hfdrive_windows::cfapi::identity::PlaceholderIdentity::directory(
                    self.config.workspace,
                    file.item_id,
                ),
            };
            match hfdrive_windows::cfapi::ops::delete_owned_placeholder(&absolute, &live, &identity)
            {
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { .. }) => {}
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(_)) => {
                    return Err(blocked(
                        "the entry changed before deletion; it is preserved for inspection",
                    ));
                }
                Err(_)
                    if matches!(
                        absolute.symlink_metadata(),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound
                    ) =>
                {
                    // The entry vanished before its handle could be opened:
                    // idempotent only while the reviewed plan is current.
                    if !plan_current {
                        return Err(blocked(
                            "the entry vanished and the reviewed plan is no longer current; prepare a fresh preview",
                        ));
                    }
                }
                Err(_) => {
                    return Err(blocked(
                        "the entry could not be removed; it is preserved for inspection",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Complete live residue scan run before unregistration: after
    /// conversion/deletion the on-disk root must contain no provider-managed
    /// placeholder residue. The scan is a full metadata walk (never content
    /// reads) and must complete: a denied directory or overflowed budget
    /// blocks unregistration instead of hiding residue. Every reviewed
    /// abandoned entry must also be verifiably gone.
    pub(crate) fn live_residue(
        &self,
        root: &std::path::Path,
        expected_identity: &hfdrive_windows::filesystem::FileIdentity,
        abandoned: &[crate::sync::engine::UnlinkFile],
    ) -> Result<(), UnlinkBlocked> {
        let identity_matches = || {
            query_file_state(root).is_ok_and(|state| {
                state.identity.volume_serial_number == expected_identity.volume_serial_number
                    && state.identity.file_id == expected_identity.file_id
            })
        };
        if !identity_matches() {
            return Err(UnlinkBlocked::new(
                "the validated root path or identity changed; prepare a fresh unlink preview",
            ));
        }
        for file in abandoned {
            if root.join(&file.path).symlink_metadata().is_ok() {
                return Err(UnlinkBlocked {
                    reason: "an abandoned entry is still present after removal",
                    files: vec![file.path.to_string_lossy().into_owned()],
                });
            }
        }
        use hfdrive_windows::filesystem::{MetadataEntry, ScanBudget, VisitFlow, scan_metadata};
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let mut residue: Vec<String> = Vec::new();
        let mut visit = |entry: &MetadataEntry| {
            if (entry.placeholder.is_placeholder() || entry.placeholder.is_sync_root())
                && residue.len() < 32
            {
                residue.push(entry.relative_path.to_string_lossy().into_owned());
            }
            VisitFlow::Continue
        };
        let report = scan_metadata(root, &ScanBudget::default(), &cancel, &mut visit)
            .map_err(|_| UnlinkBlocked::new("the live residue scan could not walk the root"))?;
        if !identity_matches() {
            return Err(UnlinkBlocked::new(
                "the validated root path or identity changed during the residue scan",
            ));
        }
        if !report.complete {
            return Err(UnlinkBlocked {
                reason: "the live residue scan could not prove the root is clean; unregistration is withheld",
                files: report
                    .denied
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect(),
            });
        }
        if !residue.is_empty() {
            return Err(UnlinkBlocked {
                reason: "managed placeholder residue remains in the root; unregistration is withheld",
                files: residue,
            });
        }
        Ok(())
    }

    /// Preserves every required item before unlink, then converts fully
    /// resident placeholders to normal files.
    ///
    /// Contract (matches `cfapi::revert_to_normal`):
    ///
    /// * dirty local content is durably exported to the recovery area first —
    ///   preservation failure blocks unlink naming the file;
    /// * online-only content is hydrated and residency verified; content that
    ///   cannot be made resident blocks unlink naming the file
    ///   (`cfapi` reports `Precondition` for such entries);
    /// * conversion runs with the strict identity/size/mtime/exact-USN guard:
    ///   `Applied` is idempotent for already-normal files, `Mismatch` leaves
    ///   the file preserved untouched and routed to the recovery path (never
    ///   forced), and only conversion that needs unavailable bytes blocks.
    ///
    /// Only when nothing partially hydrated remains may the caller disconnect
    /// and unregister.
    pub async fn preserve_all_for_unlink(
        &self,
        root: &std::path::Path,
        plan: &crate::sync::engine::UnlinkPlan,
    ) -> Result<(), UnlinkBlocked> {
        // 1. Dirty content is exported to the recovery area outside the root.
        //    Staged snapshots are already durable there.
        let mut blocked: Vec<String> = Vec::new();
        for item in self
            .state
            .list_all_items(self.config.connection_id, true)
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?
        {
            if item.deleted {
                continue;
            }
            let Some(path) =
                registry_path(&self.state, self.config.connection_id, item.item_id).await
            else {
                blocked.push(format!(
                    "item {} has no resolvable local path",
                    item.item_id
                ));
                continue;
            };
            let dirty = match self
                .state
                .observation(self.config.connection_id, item.item_id)
                .await
            {
                Ok(Some(observation)) => observation.dirty,
                Ok(None) => false,
                Err(_) => {
                    blocked.push(path.to_string_lossy().into_owned());
                    continue;
                }
            };
            if dirty && self.export_dirty_bytes(root, &path).is_err() {
                blocked.push(path.to_string_lossy().into_owned());
            }
        }
        let actions = self
            .state
            .list_local_actions(self.config.connection_id, Some(LocalActionState::Pending))
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?;
        for action in actions {
            if let Some(source) = &action.source_path
                && self.export_dirty_bytes(root, source).is_err()
            {
                blocked.push(source.to_string_lossy().into_owned());
            }
        }
        if !blocked.is_empty() {
            return Err(UnlinkBlocked {
                reason: "unsynchronized content could not be exported",
                files: blocked,
            });
        }

        // 2. Every online-only placeholder is hydrated and residency verified.
        let mut online_only: Vec<String> = Vec::new();
        for item in self
            .state
            .list_all_items(self.config.connection_id, true)
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?
        {
            if item.deleted || item.kind != hfdrive_state::ItemKind::File {
                // Directory placeholders (including the root) have no file
                // bytes to hydrate; conversion handles them separately below.
                continue;
            }
            let Some(path) =
                registry_path(&self.state, self.config.connection_id, item.item_id).await
            else {
                online_only.push(format!(
                    "item {} has no resolvable local path",
                    item.item_id
                ));
                continue;
            };
            let absolute = root.join(&path);
            let live = match query_file_state(&absolute) {
                Ok(live) => live,
                // Already absent: nothing to hydrate; the entry is in its
                // desired end state. Idempotent, never a block.
                Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => continue,
                Err(_) => {
                    online_only.push(path.to_string_lossy().into_owned());
                    continue;
                }
            };
            if live.identity.may_not_be_materialized() && live.size > 0 {
                let range = hfdrive_core::storage::ByteRange::new(0, live.size, live.size)
                    .map_err(|_| UnlinkBlocked::new("placeholder size exceeds the range bound"))?;
                let hydrated = hfdrive_windows::cfapi::ops::hydrate_range(&absolute, range)
                    .and_then(|_| {
                        hfdrive_windows::cfapi::ops::resident_bytes(&absolute, live.size)
                    });
                // Residency is proven from real on-disk ranges, never recall
                // attributes: every byte must be resident for the entry to
                // count as hydrated.
                let resident = matches!(hydrated, Ok(size) if size >= live.size);
                if !resident {
                    online_only.push(path.to_string_lossy().into_owned());
                }
            }
        }
        if !online_only.is_empty() {
            // Unlink requires fully resident content; unavailable bytes block
            // removal and are listed for the caller.
            return Err(UnlinkBlocked {
                reason: "unlink requires fully resident content; hydrate or export before conversion",
                files: online_only,
            });
        }
        if plan.conflict_files > 0 {
            return Err(UnlinkBlocked {
                reason: "unresolved conflicts must be resolved before removal",
                files: Vec::new(),
            });
        }
        Ok(())
    }

    /// Converts every fully resident placeholder to a normal file through the
    /// guarded `cfapi::revert_to_normal`.
    ///
    /// Contract: an already-normal file is idempotent `Applied` (no OS call);
    /// a strict identity/size/mtime/exact-USN guard runs first and `Mismatch`
    /// leaves the entry preserved untouched on the recovery path (never
    /// forced); content that is not fully resident or an OS refusal blocks
    /// unlink naming the affected files. Pin state is not a precondition —
    /// pinned resident content converts with its bytes kept.
    ///
    /// `Mismatch(UsnUnknown)` has two distinct causes with different
    /// treatments:
    ///
    /// * the volume has no usable USN journal (`file_usn_of` is `None` and
    ///   the live state carries no USN on every read): the strict guard can
    ///   **never** match on this volume. This is an actionable block ("volume
    ///   provides no USN evidence; conversion cannot be verified") — no bytes
    ///   are at risk, the file simply stays managed;
    /// * the journal exists but one read's evidence is missing (expected USN
    ///   known, live read failed): a retryable evidence gap — re-observe once
    ///   and retry; if it persists the entry is listed as unverifiable rather
    ///   than treated as dirty content.
    ///
    /// `Applied { usn: Some(_) }` records a conversion that landed just now;
    /// `Applied { usn: None }` is the already-normal fast path or a
    /// conversion on a volume without a journal after the fact.
    ///
    /// `skip` names the items a lossy removal will abandon: those stay
    /// placeholders until the guarded abandonment converts nothing and
    /// deletes them. Every other managed entry is converted here.
    pub async fn revert_placeholders_to_normal(
        &self,
        root: &std::path::Path,
        skip: &std::collections::BTreeSet<ItemId>,
    ) -> Result<(), UnlinkBlocked> {
        let mut blocked: Vec<String> = Vec::new();
        let mut no_usn_evidence: Vec<String> = Vec::new();
        let mut unverified: Vec<String> = Vec::new();
        for item in self
            .state
            .list_all_items(self.config.connection_id, true)
            .await
            .map_err(|_| UnlinkBlocked::new("durable state is unavailable"))?
        {
            // The registered root has Windows' own cloud reparse metadata,
            // not an HF Drive child identity. Unregister clears it after the
            // residue scan has proved that all descendants are safe.
            if item.deleted
                || item.item_id == self.config.root_item_id
                || skip.contains(&item.item_id)
            {
                continue;
            }
            let Some(path) =
                registry_path(&self.state, self.config.connection_id, item.item_id).await
            else {
                unverified.push(format!(
                    "item {} has no resolvable local path",
                    item.item_id
                ));
                continue;
            };
            let absolute = root.join(&path);
            let live = match query_file_state(&absolute) {
                Ok(live) => live,
                // Already absent: nothing to convert; the entry is in its
                // desired end state. Idempotent, never a block.
                Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => continue,
                Err(_) => {
                    unverified.push(path.to_string_lossy().into_owned());
                    continue;
                }
            };
            let placeholder = hfdrive_windows::filesystem::volume::placeholder_state(
                live.identity.attributes,
                live.identity.reparse_tag,
            );
            if !placeholder.is_placeholder() {
                // Already a normal file: conversion is idempotent and needs
                // no OS call (`Applied { usn: None }` fast path).
                continue;
            }
            // Conversion preserves the file's bytes, so workspace and item
            // ownership is enough. A stale content version is exactly what a
            // dirty/local placeholder can carry; it must not block a safe
            // removal. Entries a lossy removal would abandon are in `skip`
            // and were never converted; they still require exact-version
            // proof at deletion time.
            match hfdrive_windows::cfapi::read_placeholder_identity(
                &absolute,
                Some(self.config.workspace),
            ) {
                Ok(Some(identity)) if identity.item == item.item_id => {}
                Ok(Some(_)) | Ok(None) => {
                    blocked.push(path.to_string_lossy().into_owned());
                    continue;
                }
                Err(_) => {
                    unverified.push(path.to_string_lossy().into_owned());
                    continue;
                }
            }
            match hfdrive_windows::cfapi::revert_to_normal(&absolute, &live) {
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { .. }) => {
                    // `usn: Some(_)` converted just now; `usn: None` means no
                    // journal evidence after conversion. Both keep the bytes.
                }
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(
                    hfdrive_windows::cfapi::ops::GuardMismatch::UsnUnknown,
                )) => {
                    // Two causes, deliberately distinguished.
                    let journal_usn = hfdrive_windows::filesystem::usn::file_usn_of(&absolute)
                        .ok()
                        .flatten();
                    if live.usn.is_none() && journal_usn.is_none() {
                        // (b) No USN journal on this volume: the strict
                        // guard can never match here. Actionable block, not
                        // the dirty-content recovery path: no bytes at risk.
                        no_usn_evidence.push(path.to_string_lossy().into_owned());
                        continue;
                    }
                    // (a) Retryable evidence gap: re-observe once and retry.
                    let retry = query_file_state(&absolute).ok().and_then(|fresh| {
                        match hfdrive_windows::cfapi::revert_to_normal(&absolute, &fresh) {
                            Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Applied { .. }) => {
                                Some(())
                            }
                            Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(
                                hfdrive_windows::cfapi::ops::GuardMismatch::UsnUnknown,
                            )) => None,
                            // Any other guard mismatch leaves the placeholder
                            // untouched and therefore blocks unregistration.
                            Ok(_) => {
                                blocked.push(path.to_string_lossy().into_owned());
                                Some(())
                            }
                            Err(_) => {
                                blocked.push(path.to_string_lossy().into_owned());
                                Some(())
                            }
                        }
                    });
                    if retry.is_none() {
                        unverified.push(path.to_string_lossy().into_owned());
                    }
                }
                Ok(hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(_)) => {
                    // The guard preserved the placeholder, so removal is not
                    // complete and unregistration must not proceed.
                    blocked.push(path.to_string_lossy().into_owned());
                }
                Err(_) => {
                    // `Precondition` (or any OS refusal): the entry needs
                    // unavailable bytes; block and list it.
                    blocked.push(path.to_string_lossy().into_owned());
                }
            }
        }
        if !no_usn_evidence.is_empty() {
            return Err(UnlinkBlocked {
                reason: "volume provides no USN evidence; conversion cannot be verified",
                files: no_usn_evidence,
            });
        }
        if !unverified.is_empty() {
            return Err(UnlinkBlocked {
                reason: "local identity evidence is unavailable; conversion cannot be verified",
                files: unverified,
            });
        }
        if !blocked.is_empty() {
            return Err(UnlinkBlocked {
                reason: "placeholder conversion refused these entries",
                files: blocked,
            });
        }
        Ok(())
    }

    /// Pauses remote scheduling. Observation and durable intent continue.
    ///
    /// The pause is authoritative for the round already dispatching: its token
    /// is cancelled here, so an in-flight upload or conditional `HEAD` write
    /// stops instead of running to completion. `drive` also re-checks the flag
    /// under the dispatch gate, so no queued upload or `HEAD` mutation starts
    /// after this call returns.
    pub fn pause(&self) {
        self.paused.send_replace(true);
        self.health.send_modify(|health| health.paused = true);
        let active = self
            .active_round
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(token) = active {
            token.cancel();
        }
    }

    /// Retires the round's published token. `drive` holds the dispatch gate for
    /// the whole round, so at most one round is ever installed here; a `pause`
    /// that already took and cancelled it simply finds the slot empty.
    fn clear_active_round(&self, _cancel: &CancellationToken) {
        let mut slot = self
            .active_round
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = None;
    }

    /// Waits for the round already cancelled by [`Self::pause`] without
    /// changing the pause flag again. A visibility observer uses this split so
    /// its release permit covers only the synchronous pause, never a database
    /// wait or an in-flight round; a newer accepted release may resume while
    /// this wait is still finishing.
    pub(crate) async fn wait_quiesced(&self) {
        let _round = self.dispatch.lock().await;
    }

    /// Quiesces dispatch in memory: pauses remote scheduling and waits for the
    /// in-flight drive round to finish. Observation and the durable pause
    /// intent continue untouched; after this returns, no publication dispatch
    /// is running or can start until `resume`.
    pub async fn quiesce(&self) {
        self.pause();
        self.wait_quiesced().await;
    }

    /// Resumes remote scheduling; the next drive revalidates capabilities.
    pub fn resume(&self) {
        self.reconcile_requested.store(true, Ordering::Release);
        self.paused.send_replace(false);
        self.health.send_modify(|health| health.paused = false);
    }

    /// Records one remote-watch notification. A watch failure is observable
    /// in health and never stops this connection's drive loop or its CFAPI
    /// runtime: the independent poll and the durable intent remain intact.
    fn note_watch_update(&self, update: WatchUpdate) {
        self.health.send_modify(|health| {
            match update {
                WatchUpdate::HeadInvalidated { source } => {
                    // A durably recorded and acknowledged change proves durable
                    // persistence again. Only an event/reset-sourced one proves
                    // the event stream itself: a poll firing is not evidence that
                    // SSE recovered.
                    match source {
                        crate::remote_watch::NoticeSource::Poll => {
                            if matches!(health.watch_error, Some(WatchFailure::Persistence)) {
                                health.watch_error = None;
                            }
                        }
                        crate::remote_watch::NoticeSource::Event
                        | crate::remote_watch::NoticeSource::Resync => {
                            health.watch_error = None;
                        }
                    }
                }
                WatchUpdate::WatchFailed(failure) => {
                    health.watch_error = Some(failure);
                }
            }
        });
    }

    /// Current health projection for the parent's status layer.
    ///
    /// The runtime liveness is folded in here, never trusted from the stale
    /// snapshot: a missing, cancelled or finished CFAPI runtime is always
    /// reported as such and is never presented as if it were driving the
    /// root. Local data is preserved in every state.
    pub async fn health(&self) -> ConnectionHealth {
        let mut health = self.health.borrow().clone();
        // The pause channel changes synchronously in pause/resume. The worker's
        // health snapshot is only refreshed after a drive round and must never
        // make an immediate resume look paused again.
        health.paused = *self.paused.borrow();
        health.runtime = self.runtime_state().await;
        if health.runtime.is_active()
            && self
                .observer
                .lock()
                .await
                .as_ref()
                .is_none_or(|observer| !observer.is_running())
            && health.last_error.as_ref().is_none_or(|error| {
                error.message() == Self::LOCAL_DISCOVERY_STARTING
                    || error.message()
                        == "Local file observation is unavailable; reconnect the drive"
                    || matches!(error, HealthError::InventoryUnstarted)
            })
        {
            // A pump without an observer has a primary work error even before
            // its first drive round. Never replace a more specific recorded
            // persistence, capture or publication failure with this generic one.
            health.last_error = Some(HealthError::LocalDiscovery(
                "Local file observation is unavailable; reconnect the drive".to_owned(),
            ));
        }
        health
    }

    /// Live liveness of this connection's CFAPI runtime, rechecked on every
    /// call: a pump handle being present is not proof that the task is still
    /// running.
    pub async fn runtime_state(&self) -> RuntimeState {
        let pump = self.pump.lock().await;
        pump_liveness(&self.cancel, pump.as_ref())
    }

    /// Whether the live pump drives a connected CFAPI sync root. Only such a
    /// root may acquire or re-assert its Windows registration: a registered
    /// root whose pipeline is not connected makes the Cloud Files filter
    /// reject ordinary creates in its tree
    /// (`ERROR_FLT_INVALID_NAME_REQUEST`).
    pub(crate) async fn drives_connected_root(&self) -> bool {
        self.pump
            .lock()
            .await
            .as_ref()
            .is_some_and(|handle| handle.connected_root)
    }

    /// True when this connection may dispatch remote mutation.
    pub fn writable(&self) -> bool {
        matches!(self.config.mode, hfdrive_state::ConnectionMode::Writable)
    }

    /// The round context for engine-driven publication work (explicit
    /// initialization).
    pub fn round_context<'a>(&'a self, cancel: &'a CancellationToken) -> RoundContext<'a, R> {
        RoundContext {
            state: &self.state,
            remote: &self.remote,
            connection: self.config.connection_id,
            workspace: self.config.workspace,
            root_item_id: self.config.root_item_id,
            device_id: self.config.device_id,
            mode: match self.config.mode {
                hfdrive_state::ConnectionMode::ReadOnly => ReconcileMode::ReadOnly,
                hfdrive_state::ConnectionMode::Writable => ReconcileMode::Writable,
            },
            root: &self.config.root,
            staging_dir: &self.config.staging_dir,
            recovery_dir: &self.config.recovery_dir,
            scheduler: &self.scheduler,
            echo: &self.echo,
            plan_cache: &self.plan_cache,
            cancel,
        }
    }

    // -----------------------------------------------------------------------
    // Observation ingestion
    // -----------------------------------------------------------------------

    /// Classifies one watcher/CFAPI batch and persists generations and intents
    /// before any effect. Watcher overflow voids deletion evidence.
    pub(crate) async fn ingest_observations(
        &self,
        batch: crate::sync::observe::ObservationBatch,
    ) -> Result<(), ()> {
        self.ingest_observations_from(batch, ObservationSource::Notification)
            .await
    }

    async fn ingest_observations_from(
        &self,
        batch: crate::sync::observe::ObservationBatch,
        source: ObservationSource,
    ) -> Result<(), ()> {
        let _selection = self.selection.lock().await;
        let result: Result<(), ()> = async {
            if batch.rescan_required {
                self.scan_requested.store(true, Ordering::Release);
                self.state
                    .invalidate_scan(self.config.connection_id)
                    .await
                    .map_err(|_| ())?;
            }
            let mut echo = self.echo.lock().await;
            for observation in batch.observations {
                let classification = classify_observation(
                    &self.state,
                    self.config.connection_id,
                    self.config.root_item_id,
                    &self.config.root,
                    &echo,
                    &observation.relative_path,
                    observation.action,
                    now_ms(),
                )
                .await;
                // Only queued notifications consume this path's coverage.
                // A scan can see the applied result before RenamedTo arrives.
                if source == ObservationSource::Notification {
                    echo.forget(&observation.relative_path);
                }
                match classification {
                    Classification::Echo { .. }
                    | Classification::Excluded
                    | Classification::Ignored => {}
                    Classification::Materialized {
                        item_id,
                        observed_usn,
                    } => {
                        self.state
                            .record_materialized(self.config.connection_id, item_id, observed_usn)
                            .await
                            .map_err(|_| ())?;
                    }
                    Classification::RescanRequired => {
                        self.scan_requested.store(true, Ordering::Release);
                        self.state
                            .invalidate_scan(self.config.connection_id)
                            .await
                            .map_err(|_| ())?;
                    }
                    Classification::Created {
                        item_id,
                        is_directory,
                        state,
                        replaces,
                    } => {
                        self.persist_change(
                            item_id,
                            &observation.relative_path,
                            Some(is_directory),
                            &state,
                            true,
                            replaces,
                        )
                        .await?;
                    }
                    Classification::ContentChanged { item_id, state } => {
                        self.persist_change(
                            item_id,
                            &observation.relative_path,
                            None,
                            &state,
                            false,
                            None,
                        )
                        .await?;
                    }
                    Classification::Moved { item_id, state } => {
                        self.persist_move(item_id, &observation.relative_path, &state)
                            .await?;
                    }
                    Classification::Removed { item_id } => {
                        self.pending_removals.lock().await.park(
                            item_id,
                            observation.relative_path.clone(),
                            now_ms(),
                        );
                        self.scan_requested.store(true, Ordering::Release);
                        self.state
                            .invalidate_scan(self.config.connection_id)
                            .await
                            .map_err(|_| ())?;
                    }
                    Classification::UntrackedRemoval => {
                        self.state
                            .invalidate_scan(self.config.connection_id)
                            .await
                            .map_err(|_| ())?;
                    }
                }
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            self.persistence_failed.store(true, Ordering::Release);
            self.local_failure("Local changes could not be recorded; local files are preserved");
        }
        result
    }

    /// Persists a create/content change with its resolved parent.
    async fn persist_change(
        &self,
        item_id: ItemId,
        relative_path: &std::path::Path,
        is_directory: Option<bool>,
        state: &FileState,
        is_create: bool,
        replaces: Option<ActionId>,
    ) -> Result<(), ()> {
        // A creation that replaces an interrupted `CreatePlaceholder`
        // commits as that action's replacement entry: its registry row and
        // intent commit together under the action's operation, so the requeued
        // intent path adopts the recorded replacement instead of minting a
        // second identity.
        let mut operation =
            replaces.and_then(|action| OperationId::from_uuid(*action.as_uuid()).ok());
        let mut replaced_operation = None;
        let mut reusable = None;
        if !is_create {
            // A repeated observation of one uncaptured file must update the
            // existing intent, not mint a second capture operation. Prefer a
            // still-uncaptured Create: a later Content intent cannot create
            // the item's namespace on its own.
            let mut content_candidate = None;
            for entry in self
                .state
                .active_outbox_for_item(self.config.connection_id, item_id, 16)
                .await
                .map_err(|_| ())?
            {
                if entry.object_ref.is_some() || entry.snapshot_id.is_some() {
                    continue;
                }
                match parse_intent(&entry) {
                    Ok(intent @ SyncIntent::Create { .. }) => {
                        reusable = Some((entry.operation_id, intent));
                        break;
                    }
                    Ok(intent @ SyncIntent::Content { .. }) => {
                        content_candidate = Some((entry.operation_id, intent));
                    }
                    _ => {}
                }
            }
            if reusable.is_none() {
                reusable = content_candidate;
            }
        }
        let Some(parent) = self.resolve_parent(relative_path).await else {
            return Err(());
        };
        let name = file_name(relative_path);
        let modified_at = display_timestamp(state.last_write_time_100ns);
        let metadata_json = serde_json::json!({
            "size": state.size,
            "modified_at": modified_at,
            "last_write_time_100ns": state.last_write_time_100ns,
            "file_id": hex::encode(state.identity.file_id),
        });
        if !is_create {
            // A placeholder transition changes the USN, not the file's
            // identity, size or timestamps. Rebinding the observation cursor
            // is enough; minting another content intent here would race the
            // capture that is already in flight for the same bytes.
            let existing = self
                .state
                .item(self.config.connection_id, item_id)
                .await
                .map_err(|_| ())?;
            if let Some(existing) = existing {
                let metadata = &existing.metadata_json;
                let same_file = metadata.get("file_id").and_then(|value| value.as_str())
                    == Some(hex::encode(state.identity.file_id).as_str());
                let same_size =
                    metadata.get("size").and_then(|value| value.as_u64()) == Some(state.size);
                let same_mtime = match metadata
                    .get("last_write_time_100ns")
                    .and_then(|value| value.as_i64())
                {
                    Some(value) => value == state.last_write_time_100ns,
                    None => {
                        metadata.get("modified_at").and_then(|value| value.as_str())
                            == Some(display_timestamp(state.last_write_time_100ns).as_str())
                    }
                };
                if same_file && same_size && same_mtime {
                    if let Some(observation) = self
                        .state
                        .observation(self.config.connection_id, item_id)
                        .await
                        .map_err(|_| ())?
                        && let Some(usn) = state.usn.and_then(|usn| u64::try_from(usn).ok())
                    {
                        self.state
                            .update_observed_usn(
                                self.config.connection_id,
                                item_id,
                                observation.generation,
                                usn,
                            )
                            .await
                            .map_err(|_| ())?;
                    }
                    return Ok(());
                }
            }
        }
        let content = (!is_directory.unwrap_or(false)).then(|| PendingContent {
            upload_id: *UploadId::new().as_uuid(),
            version_id: *VersionId::new().as_uuid(),
            modified_at: modified_at.clone(),
        });
        let intent = if let Some((existing_operation, mut existing_intent)) = reusable {
            match &mut existing_intent {
                SyncIntent::Create {
                    content: Some(pending),
                    ..
                }
                | SyncIntent::Content {
                    content: pending, ..
                } => {
                    pending.modified_at = modified_at.clone();
                }
                _ => {}
            }
            operation = Some(existing_operation);
            replaced_operation = Some(existing_operation);
            existing_intent
        } else if is_create {
            SyncIntent::Create {
                item_id: *item_id.as_uuid(),
                parent_id: parent,
                name,
                kind: if is_directory.unwrap_or(false) {
                    IntentKind::Directory
                } else {
                    IntentKind::File
                },
                content,
            }
        } else {
            SyncIntent::Content {
                item_id: *item_id.as_uuid(),
                content: content.unwrap_or_else(|| PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at,
                }),
            }
        };
        let item = if let SyncIntent::Create { name, .. } = &intent {
            Some(hfdrive_state::ItemRecord {
                connection_id: self.config.connection_id,
                item_id,
                parent_id: Some(
                    ItemId::from_uuid(parent).expect("resolved parent is a non-nil item"),
                ),
                name: name.clone(),
                name_key: String::from_utf8(hfdrive_core::names::collision_key(name))
                    .expect("collision keys are UTF-8"),
                kind: if is_directory == Some(true) {
                    hfdrive_state::ItemKind::Directory
                } else {
                    hfdrive_state::ItemKind::File
                },
                revision: operation.unwrap_or_default(),
                content_version_id: None,
                deleted: false,
                metadata_json: metadata_json.clone(),
            })
        } else {
            let mut existing = self
                .state
                .item(self.config.connection_id, item_id)
                .await
                .map_err(|_| ())?;
            if let Some(existing) = &mut existing {
                existing.metadata_json = metadata_json;
            }
            existing
        };
        self.persist_intent(
            intent,
            item,
            state.usn.and_then(|usn| u64::try_from(usn).ok()),
            operation,
            replaced_operation,
        )
        .await
    }

    /// Persists a move/rename with its resolved parent.
    async fn persist_move(
        &self,
        item_id: ItemId,
        relative_path: &std::path::Path,
        _state: &FileState,
    ) -> Result<(), ()> {
        let Some(parent) = self.resolve_parent(relative_path).await else {
            return Err(());
        };
        self.persist_intent(
            SyncIntent::Move {
                item_id: *item_id.as_uuid(),
                parent_id: parent,
                name: file_name(relative_path),
            },
            None,
            _state.usn.and_then(|usn| u64::try_from(usn).ok()),
            None,
            None,
        )
        .await
    }

    /// Resolves the parent directory of a relative path to its item id
    /// (`nil` only for root-level items, where the root directory is the
    /// connection's `root_item_id`).
    async fn resolve_parent(&self, relative_path: &std::path::Path) -> Option<uuid::Uuid> {
        match relative_path.parent() {
            None => Some(*self.config.root_item_id.as_uuid()),
            Some(parent) if parent.as_os_str().is_empty() => {
                Some(*self.config.root_item_id.as_uuid())
            }
            Some(parent) => {
                let components: Vec<String> = parent
                    .components()
                    .map(|component| component.as_os_str().to_string_lossy().into_owned())
                    .collect();
                let parent_id = resolve_item(
                    &self.state,
                    self.config.connection_id,
                    self.config.root_item_id,
                    &components,
                )
                .await?;
                Some(*parent_id.as_uuid())
            }
        }
    }

    /// Item identity, generation, and intent commit together before capture.
    /// A replacement of an interrupted journaled action commits under that
    /// action's own operation; every other intent gets a fresh one.
    async fn persist_intent(
        &self,
        intent: SyncIntent,
        item: Option<hfdrive_state::ItemRecord>,
        usn: Option<u64>,
        operation: Option<OperationId>,
        replaces: Option<OperationId>,
    ) -> Result<(), ()> {
        let result = async {
            let base = self
                .state
                .baseline(self.config.connection_id)
                .await?
                .applied_commit;
            let entry = intent_entry(
                self.config.connection_id,
                operation.unwrap_or_default(),
                Some(intent.item_id()),
                base,
                None,
                0,
                &intent,
            )
            .map_err(|_| {
                hfdrive_state::StateError::Io(std::io::Error::other("invalid local intent"))
            })?;
            match replaces {
                Some(replaced) => {
                    self.state
                        .record_observed_work_replacing(item, entry, usn, replaced)
                        .await
                }
                None => self.state.record_observed_work(item, entry, usn).await,
            }
        }
        .await
        .map(|_| ())
        .map_err(|_| ());
        if result.is_err() {
            self.persistence_failed.store(true, Ordering::Release);
            self.local_failure("Local changes could not be recorded; local files are preserved");
        }
        result
    }

    fn local_failure(&self, message: &str) {
        self.local_ready.store(false, Ordering::Release);
        // The local diagnostic is stored independently of the remote/work
        // evidence: a standing work failure keeps its own slot, but the local
        // evidence survives every remote recovery and can never be lost to a
        // passing work error. The projection slot keeps its existing
        // class-preserving behavior on top of that. The update is atomic
        // against the current health value.
        self.health.send_modify(|health| {
            let error = HealthError::LocalDiscovery(message.to_owned());
            health.local_error = Some(error.clone());
            if matches!(
                health.last_error,
                None | Some(HealthError::LocalDiscovery(_) | HealthError::InventoryUnstarted)
            ) {
                health.last_error = Some(error);
            }
        });
    }

    async fn scan_local(&self) {
        let result: Result<(), &'static str> = async {
            let previous = self
                .state
                .scan_state(self.config.connection_id)
                .await
                .map_err(|_| "Local scan state is unavailable")?
                .ok_or("Local scan state is missing")?;
            let known = self
                .state
                .list_all_items(self.config.connection_id, false)
                .await
                .map_err(|_| "Local item registry is unavailable")?;
            self.state
                .begin_scan(
                    self.config.connection_id,
                    previous.volume_id,
                    previous.journal_id,
                )
                .await
                .map_err(|_| "Local discovery could not be recorded")?;
            if let Some(observer) = self.observer.lock().await.as_ref() {
                observer.begin_scan();
            }
            let root = self.config.root.clone();
            let cancelled = Arc::new(AtomicBool::new(false));
            let scan_cancel = cancelled.clone();
            let mut scan = tokio::task::spawn_blocking(move || {
                crate::sync::observe::enumerate_metadata(&root, &scan_cancel)
            });
            let (entries, report) = tokio::select! {
                result = &mut scan => result.map_err(|_| "Local discovery task failed")?
                    .map_err(|_| "Local discovery failed; local files are preserved")?,
                _ = self.cancel.cancelled() => {
                    cancelled.store(true, Ordering::Release);
                    let _ = scan.await;
                    return Err("Local discovery was cancelled");
                }
            };
            let observations = entries
                .iter()
                .map(|entry| crate::sync::observe::RawObservation {
                    relative_path: entry.relative_path.clone(),
                    action: hfdrive_windows::filesystem::WatchAction::Modified,
                })
                .collect();
            self.ingest_observations_from(
                crate::sync::observe::ObservationBatch {
                    observations,
                    rescan_required: false,
                },
                ObservationSource::Scan,
            )
            .await
            .map_err(|()| "Local changes could not be recorded")?;
            if !report.complete
                || report.overflow
                || self.persistence_failed.load(Ordering::Acquire)
            {
                return Err("Local discovery is incomplete; no deletions were inferred");
            }
            let lost = self
                .observer
                .lock()
                .await
                .as_ref()
                .is_none_or(|observer| !observer.is_running() || observer.overflowed());
            if lost || self.cancel.is_cancelled() {
                return Err(
                    "Local observation changed during discovery; no deletions were inferred",
                );
            }
            let completed = self
                .state
                .complete_scan(self.config.connection_id, None)
                .await
                .map_err(|_| "Local discovery completion could not be recorded")?;
            if !completed.may_infer_deletion() {
                return Err("Local discovery was invalidated; no deletions were inferred");
            }
            // Earlier scan ingestion has released its selection guard. Keep
            // this separate guard through every evidence read and intent write.
            let _selection = self.selection.lock().await;
            let explicit: std::collections::HashSet<_> = self
                .pending_removals
                .lock()
                .await
                .release(true)
                .into_iter()
                .collect();
            let seen: std::collections::HashSet<_> = entries
                .iter()
                .map(|entry| entry.relative_path.as_path())
                .collect();
            let by_id: std::collections::HashMap<_, _> =
                known.iter().map(|item| (item.item_id, item)).collect();
            for item in &known {
                if item.item_id == self.config.root_item_id {
                    continue;
                }
                let observation = self
                    .state
                    .observation(self.config.connection_id, item.item_id)
                    .await
                    .map_err(|_| "Local observation state is unavailable")?;
                #[cfg(test)]
                {
                    let gate = self
                        .scan_deletion_gate
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take();
                    if let Some((reached, resume)) = gate {
                        let _ = reached.send(());
                        let _ = resume.await;
                    }
                }
                // Selection journals generation zero without proving local
                // presence. Its absence must materialize, never tombstone.
                if observation
                    .as_ref()
                    .is_some_and(|observation| observation.generation == 0)
                    || (!explicit.contains(&item.item_id) && observation.is_none())
                {
                    continue;
                }
                let mut names = Vec::new();
                let mut current = item;
                while let Some(parent) = current.parent_id {
                    names.push(current.name.as_str());
                    if names.len() > 512 {
                        return Err("Local item ancestry is invalid");
                    }
                    current = by_id
                        .get(&parent)
                        .copied()
                        .ok_or("Local item ancestry is incomplete")?;
                }
                let path: PathBuf = names.into_iter().rev().collect();
                if seen.contains(path.as_path()) {
                    continue;
                }
                match std::fs::symlink_metadata(self.config.root.join(&path)) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let echo = self.echo.lock().await;
                        if matches!(
                            classify_observation(
                                &self.state,
                                self.config.connection_id,
                                self.config.root_item_id,
                                &self.config.root,
                                &echo,
                                &path,
                                hfdrive_windows::filesystem::WatchAction::Removed,
                                now_ms(),
                            )
                            .await,
                            Classification::Echo { .. } | Classification::Excluded
                        ) {
                            continue;
                        }
                        drop(echo);
                        if self
                            .observer
                            .lock()
                            .await
                            .as_ref()
                            .is_none_or(LocalObserver::overflowed)
                        {
                            return Err("Local observation was lost; deletion inference stopped");
                        }
                        self.persist_intent(
                            SyncIntent::Delete {
                                item_id: *item.item_id.as_uuid(),
                            },
                            None,
                            None,
                            None,
                            None,
                        )
                        .await
                        .map_err(|()| "Local changes could not be recorded")?;
                    }
                    Err(_) => {
                        return Err(
                            "A local item could not be inspected; no deletion was inferred",
                        );
                    }
                    Ok(_) => {}
                }
            }
            if self.persistence_failed.load(Ordering::Acquire) {
                return Err("Local changes could not be recorded");
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => {
                self.local_ready.store(true, Ordering::Release);
                // A completed local discovery proves nothing about the remote
                // and clears exactly its own class: the startup sentinel and
                // every recorded local discovery/scan failure. An independent
                // work failure — a failed round or listing, standing drift, an
                // incomplete walk — is preserved as recorded until its own
                // remote evidence recovers. Without current ordinary evidence
                // the cleared projection is the unstarted-inventory state,
                // never the incomplete-walk message (no listing ran to stop
                // early) and never a clean one that would read as up to date.
                // That restore is exact: a standing incomplete or drift
                // projection is a `Work` entry this scan never clears, so a
                // not-current remote here can only be the unstarted one.
                self.health.send_modify(|health| {
                    if matches!(health.last_error, Some(HealthError::LocalDiscovery(_))) {
                        health.last_error = if health.ordinary_current {
                            None
                        } else {
                            Some(HealthError::InventoryUnstarted)
                        };
                    }
                    // A successful local discovery clears exactly its own
                    // independent evidence slot as well.
                    health.local_error = None;
                });
            }
            Err(message) => {
                let _ = self.state.invalidate_scan(self.config.connection_id).await;
                self.local_failure(message);
            }
        }
    }

    // -----------------------------------------------------------------------
    // The drive step
    // -----------------------------------------------------------------------

    /// One worker step: upload pass, publication round, apply pass.
    ///
    /// Holds the dispatch gate for the whole round so quiescence can await
    /// exactly the in-flight dispatch; paused is re-checked under the gate so
    /// a quiesce landing between the caller's check and this round can never
    /// start one.
    pub async fn drive(&self) {
        let _round = self.dispatch.lock().await;
        if *self.paused.borrow() {
            return;
        }
        let work = match self
            .state
            .reconciliation_work(self.config.connection_id, now_ms())
            .await
        {
            Ok(work) => work,
            Err(error) => {
                // A round that could not gather its work is a round failure:
                // it never confirms ordinary currency, so a later local scan
                // preserves this error instead of clearing it.
                self.health.send_modify(|health| {
                    health.ordinary_current = false;
                    health.last_error = Some(HealthError::Work(error.to_string()));
                });
                return;
            }
        };
        if !self.reconcile_requested.swap(false, Ordering::AcqRel) && !work.ready {
            return;
        }
        self.refresh_health().await;
        let cancel = self.cancel.child_token();
        // The round's token is published before any dispatch so `pause` can
        // cancel the work already running, not just the next round.
        *self
            .active_round
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cancel.clone());
        let ctx = self.round_context(&cancel);
        if self.writable() {
            self.upload_pass(&ctx).await;
        }
        // A pause that landed while the upload pass ran must not let this
        // round's conditional `HEAD` write start.
        if *self.paused.borrow() {
            self.clear_active_round(&cancel);
            return;
        }
        match run_round(&ctx, self.writable()).await {
            Ok(outcome) => {
                // Fallback scheduling: an ordinary inventory walk that did
                // not cover the whole tree re-requests reconciliation so the
                // next tick re-walks it. Absence in the partial listing never
                // deleted anything; the drift stays pending meanwhile.
                if outcome.ordinary_incomplete
                    || (!outcome.ordinary_inventory_observed
                        && self.health.borrow().ordinary_incomplete)
                {
                    self.reconcile_requested.store(true, Ordering::Release);
                }
                if outcome.head_observed {
                    match self
                        .state
                        .ack_head_refresh(self.config.connection_id, work.head_refresh_generation)
                        .await
                    {
                        Ok(_) => {
                            if outcome.ordinary_inventory_observed {
                                self.publish_health(&outcome);
                            }
                        }
                        Err(error) => {
                            // A round whose observation could not settle
                            // durably is a round failure: currency is never
                            // confirmed by it.
                            self.health.send_modify(|health| {
                                health.ordinary_current = false;
                                health.last_error = Some(HealthError::Work(error.to_string()));
                            });
                        }
                    }
                }
                // A round that returned before HEAD observation is not a
                // completed refresh: leave both its invalidation and a
                // standing incomplete-inventory projection untouched. An
                // observed absent HEAD acknowledges the invalidation without
                // pretending that an ordinary inventory walk ran.
            }
            Err(error) => {
                // A failed round is never current ordinary evidence: it
                // clears the tri-state so a later local scan preserves this
                // error instead of clearing it back toward `UpToDate`.
                self.health.send_modify(|health| {
                    health.ordinary_current = false;
                    health.last_error = Some(HealthError::Work(error.to_string()));
                });
            }
        }
        self.clear_active_round(&cancel);
        self.apply_pass(&ctx).await;
        self.refresh_health().await;
    }

    async fn refresh_health(&self) {
        // Counts are read before the atomic update: no cloned snapshot is
        // held across the await, so newer local evidence recorded meanwhile
        // can never be erased by this refresh.
        let counts = self.state.work_counts(self.config.connection_id).await;
        #[cfg(test)]
        tests::counts_reply_gate().await;
        let paused = *self.paused.borrow();
        let writable = self.writable();
        self.health.send_modify(|health| {
            health.paused = paused;
            health.writable = writable;
            if let Ok(counts) = &counts {
                health.pending_files = counts.pending_files;
                health.dirty_files = counts.dirty_files;
                health.conflict_files = counts.conflict_files;
            }
        });
    }

    /// The startup projection of [`ConnectionHealth::last_error`] before the
    /// first successful local discovery: exactly that discovery replaces it
    /// — clearing it under current ordinary evidence, otherwise projecting
    /// the unstarted inventory — and no other writer clears it.
    const LOCAL_DISCOVERY_STARTING: &str = "Local filesystem discovery is starting";

    /// The standing projection message of an incomplete ordinary inventory:
    /// a walk ran but never covered the whole tree, so the pages the listing
    /// never returned may hold unknown changes and the walk is retried. Only
    /// a walk that actually ran ever projects it; an inventory that never
    /// started is [`HealthError::InventoryUnstarted`].
    const ORDINARY_INVENTORY_INCOMPLETE: &str = "the ordinary inventory walk is incomplete: \
        pages the listing never returned may hold unknown changes and the walk retries";

    fn publish_health(&self, outcome: &RoundOutcome) {
        self.health.send_modify(|health| {
        health.writable = self.writable();
        // An inventory walk that did not cover the whole tree stays in the
        // projection until a complete pass succeeds: a first page holding
        // only control objects steps no candidate and increments no drift,
        // yet the pages it never returned are unknown. Zero known drift over
        // partial pages is never a synced tree.
        health.ordinary_incomplete = outcome.ordinary_incomplete;
        // The invariant: ordinary evidence is current only after an observed
        // complete ordinary inventory with zero known drift, zero outstanding
        // exact manual Hub actions and zero exact-path issues. Every weaker
        // outcome — unobserved, incomplete, drifting, manual-action or
        // issue-bearing — leaves it false, and the round failure arms clear
        // it, so `scan_local` can never clear the work error back to
        // `UpToDate` on stale or partial evidence.
        health.ordinary_current = outcome.ordinary_inventory_observed
            && !outcome.ordinary_incomplete
            && outcome.ordinary_drift == 0
            && outcome.ordinary_manual == 0
            && outcome.ordinary_issues.is_empty();
        let manual = outcome.ordinary_manual;
        let other_drift = outcome.ordinary_drift.saturating_sub(manual);
        if other_drift > 0 || !outcome.ordinary_issues.is_empty() {
            // Ordinary drift and exact-path issues are real work failures.
            // An incomplete walk may accompany them, but the failure stays
            // visible rather than being softened into pending evidence.
            let mut message = String::new();
            if health.ordinary_incomplete {
                message.push_str(Self::ORDINARY_INVENTORY_INCOMPLETE);
                message.push_str("; ");
            }
            message.push_str(&format!(
                "ordinary synchronization has {} unresolved change(s) and {} exact-path issue(s) pending",
                other_drift,
                outcome.ordinary_issues.len()
            ));
            for issue in outcome.ordinary_issues.iter().take(3) {
                message.push_str("; ");
                message.push_str(issue);
            }
            health.last_error = Some(HealthError::Work(message));
            self.reconcile_requested.store(true, Ordering::Release);
        } else if manual > 0 {
            // A guarded remote deletion is impossible, so the exact Hub
            // removal is a user action, not a provider failure. Keep the tree
            // non-current and surface the instruction without an error state.
            health.last_error = Some(HealthError::InventoryIncomplete(format!(
                "{manual} action(s) required in the Hub; follow the exact removal instructions"
            )));
            self.reconcile_requested.store(true, Ordering::Release);
        } else if health.ordinary_incomplete {
            // A partial walk with no known drift is pending evidence, not a
            // failed listing: keep it distinct so the status layer can show
            // ongoing full synchronization instead of an error.
            health.last_error = Some(HealthError::InventoryIncomplete(
                Self::ORDINARY_INVENTORY_INCOMPLETE.to_owned(),
            ));
            self.reconcile_requested.store(true, Ordering::Release);
        } else {
            // Current evidence is exactly the recovery of the independent
            // work failures and of the unstarted inventory alike, so those
            // projections clear here. A standing local discovery error keeps
            // its own recovery: only a successful local discovery clears it —
            // and a work recovery never projects a clean health while the
            // independent local evidence still stands.
            if !matches!(health.last_error, Some(HealthError::LocalDiscovery(_))) {
                health.last_error = health.local_error.clone();
            }
        }
        });
    }

    /// Drives every content-complete entry without a bound payload through
    /// capture and the staged Xet checkpoints.
    ///
    /// At most two entries run concurrently: overlapping capture/upload work
    /// is bounded while independent entries no longer serialize on each
    /// other. Each entry's failure is best-effort exactly as before — the
    /// error is recorded by [`upload_entry`] and the pass moves on to the
    /// next entry — and the staging-admission critical section inside capture
    /// remains the one capture at a time. Entries are dispatched in the
    /// durable oldest-first order only while the pass is unpaused: pause is
    /// authoritative per dispatch, so a pause landing during the pass stops
    /// the next queued upload from starting (work already dispatched drains).
    async fn upload_pass(&self, ctx: &RoundContext<'_, R>) {
        let Ok(mut entries) = self
            .state
            .list_active_outbox(self.config.connection_id, u32::MAX)
            .await
        else {
            return;
        };
        if crate::sync::publish::recover_ready_captures(ctx, &mut entries)
            .await
            .is_err()
        {
            return;
        }
        let superseded = crate::sync::plan::superseded_uncaptured(&entries);
        let now = now_ms();
        let eligible = entries
            .into_iter()
            .filter(|entry| {
                !superseded.contains(&entry.operation_id) && upload_pass_eligible(entry, now)
            })
            .collect::<Vec<_>>();
        let mut in_flight = FuturesUnordered::new();
        let mut pending = eligible.into_iter();
        loop {
            // Fill the bounded window while unpaused: the check is what makes
            // a pause land between two dispatches and stop the next upload.
            while in_flight.len() < 2 && !*self.paused.borrow() && !ctx.cancel.is_cancelled() {
                let Some(entry) = pending.next() else { break };
                // The window overlaps work; the provider-wide permit is the
                // actual upload bound shared with other drives and imports.
                in_flight.push(async move {
                    let _upload = match ctx
                        .scheduler
                        .acquire_upload(
                            crate::scheduler::WorkClass::LocalEdit,
                            *ctx.connection.as_uuid(),
                            ctx.cancel,
                        )
                        .await
                    {
                        Ok(permit) => permit,
                        Err(crate::scheduler::ScheduleError::Cancelled) => return,
                        Err(error) => {
                            ctx.record_outbox_error(
                                entry.operation_id,
                                crate::sync::work_errors::schedule_code(&error),
                                "upload admission refused; durable work remains queued",
                            )
                            .await;
                            return;
                        }
                    };
                    // Pause/cancellation may have landed while this drive
                    // waited for another drive's upload to release its slot.
                    if *self.paused.borrow() || ctx.cancel.is_cancelled() {
                        return;
                    }
                    // HF Drive patch: the admitted retry supersedes the
                    // previous attempt's errors — a bind-only retry writes
                    // no transition and no progress journal — so the
                    // activity projection stops reporting the old `Failed`
                    // while the new attempt runs. Genuinely parked work is
                    // never admitted here and keeps its classification.
                    if !matches!(
                        entry.retry_class,
                        hfdrive_state::RetryClass::NeedsUser | hfdrive_state::RetryClass::NeedsAuth
                    ) {
                        ctx.state
                            .clear_admitted_attempt_errors(ctx.connection, entry.operation_id)
                            .await
                            .ok();
                    }
                    let _ = upload_entry(ctx, &entry).await;
                });
            }
            if in_flight.is_empty() {
                return;
            }
            // Per-entry errors stay best-effort: upload_entry records them on
            // its work rows and the pass continues with the next entry.
            let _ = in_flight.next().await;
        }
    }

    /// Executes pending journaled local actions and closes finished entries
    /// with their generation guard.
    ///
    /// Read action blockers once per pass. Pending/in-progress actions block
    /// their item; a requeued action blocks other operations only while its
    /// replacement is unfinished. The replacement never blocks itself, and
    /// its completed journal row cannot remain a stale item-level blocker.
    /// Any query failure fails closed.
    async fn apply_pass(&self, ctx: &RoundContext<'_, R>) {
        let _ = crate::sync::publish::execute_pending_actions(ctx).await;
        let Ok(actions) = self
            .state
            .list_local_actions(self.config.connection_id, None)
            .await
        else {
            return;
        };
        let mut blocking_items = std::collections::BTreeSet::new();
        let mut replacements = std::collections::BTreeMap::new();
        for action in actions {
            let Some(item) = action.item_id else { continue };
            match action.state {
                LocalActionState::Pending | LocalActionState::InProgress => {
                    blocking_items.insert(item);
                }
                LocalActionState::Requeued => {
                    let Ok(operation) = OperationId::from_uuid(*action.action_id.as_uuid()) else {
                        return;
                    };
                    match self
                        .state
                        .outbox_entry(self.config.connection_id, operation)
                        .await
                    {
                        Ok(Some(entry)) if entry.state == OutboxState::Complete => {}
                        Ok(_) => {
                            // The action UUID is the replacement operation ID.
                            // A refused create can preserve its occupant under
                            // a fresh item ID, so completion must not require
                            // the replacement entry to name the original item.
                            replacements.insert(operation, item);
                        }
                        Err(_) => return,
                    }
                }
                _ => {}
            }
        }
        let Ok(entries) = self
            .state
            .list_outbox(
                self.config.connection_id,
                Some(OutboxState::LocalApplyPending),
                256,
            )
            .await
        else {
            return;
        };
        let Ok(baseline) = self.state.baseline(self.config.connection_id).await else {
            return;
        };
        let mut ancestry_verdicts = crate::sync::publish::AncestryVerdicts::new();
        for entry in entries {
            // A successful candidate settlement is only a recovery cursor.
            // The row may close after the applied base proves that candidate;
            // otherwise a failed follow-up HEAD would discard the observed
            // location/content needed to reconstruct deferred peer actions.
            if crate::sync::publish::candidate_recovery_pending(
                ctx,
                &baseline,
                &entry,
                &mut ancestry_verdicts,
            )
            .await
            .unwrap_or(true)
            {
                continue;
            }
            let blocking = match entry.item_id {
                Some(item_id) => {
                    blocking_items.contains(&item_id)
                        || replacements.iter().any(|(operation, item)| {
                            *item == item_id && *operation != entry.operation_id
                        })
                }
                None => false,
            };
            if blocking {
                continue;
            }
            match crate::sync::apply::complete_publication(
                &self.state,
                self.config.connection_id,
                entry.operation_id,
            )
            .await
            {
                Ok(hfdrive_state::CompletionOutcome::CompletedWithNewerGeneration { .. }) => {
                    replacements.remove(&entry.operation_id);
                    // The newer generation keeps dirty and gets its own
                    // intent; superseded uploads never clear it.
                    self.schedule_followup(&entry).await;
                }
                Ok(_) => {
                    replacements.remove(&entry.operation_id);
                }
                Err(error) => {
                    // A real local-apply/close failure is recorded after the
                    // attempt (state advances above cleared stale errors), so
                    // the activity projection can name it.
                    crate::sync::work_errors::record_outbox_error(
                        &self.state,
                        self.config.connection_id,
                        entry.operation_id,
                        crate::sync::work_errors::codes::LOCAL_APPLY_FAILED,
                        &format!(
                            "closing the published work failed: {}",
                            crate::sync::work_errors::state_code(&error)
                        ),
                    )
                    .await;
                }
            }
        }
    }

    /// Schedules the follow-up intent for a generation that arrived while the
    /// entry's upload was in flight.
    async fn schedule_followup(&self, entry: &OutboxEntry) {
        let Some(item_id) = entry.item_id else {
            return;
        };
        let Ok(Some(item)) = self.state.item(self.config.connection_id, item_id).await else {
            return;
        };
        let path = registry_path(&self.state, self.config.connection_id, item_id)
            .await
            .unwrap_or_else(|| PathBuf::from(&item.name));
        let Ok(state) = query_file_state(&self.config.root.join(&path)) else {
            return;
        };
        let _ = self
            .persist_intent(
                SyncIntent::Content {
                    item_id: *item_id.as_uuid(),
                    content: PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at: display_timestamp(state.last_write_time_100ns),
                    },
                },
                None,
                state.usn.and_then(|usn| u64::try_from(usn).ok()),
                None,
                None,
            )
            .await;
    }

    // -----------------------------------------------------------------------
    // Control plane
    // -----------------------------------------------------------------------

    /// Pins (or unpins) an item subtree. Requested pin and full hydration are
    /// tracked separately; a failed pin never claims availability.
    pub async fn set_pin(&self, item_id: ItemId, pin: bool) -> Result<(), PublishError> {
        let path = registry_path(&self.state, self.config.connection_id, item_id)
            .await
            .ok_or(PublishError::LocalApply("pinned item has no local path"))?;
        let request = if pin {
            hfdrive_windows::cfapi::ops::PinRequest::Pinned
        } else {
            hfdrive_windows::cfapi::ops::PinRequest::Unpinned
        };
        let outcome = crate::sync::apply::set_pin(&self.config.root.join(&path), request)
            .map_err(PublishError::LocalApply)?;
        self.state
            .set_observation_flags(
                self.config.connection_id,
                item_id,
                ObservationFlags {
                    pin_requested: Some(pin),
                    pin_complete: Some(outcome.fully_hydrated),
                    ..ObservationFlags::default()
                },
            )
            .await?;
        Ok(())
    }

    /// Frees local space for one item only with complete durable evidence:
    /// committed, clean, unpinned, conflict-free content with no staged
    /// snapshot dependency.
    pub async fn free_space(&self, item_id: ItemId) -> Result<(), PublishError> {
        let Ok(Some(item)) = self.state.item(self.config.connection_id, item_id).await else {
            return Err(PublishError::LocalApply("unknown item"));
        };
        let observation = self
            .state
            .observation(self.config.connection_id, item_id)
            .await?
            .map(|o| (o.pin_requested, o.dirty))
            .unwrap_or((false, false));
        let conflicts_open = self
            .state
            .list_conflicts(self.config.connection_id)
            .await?
            .iter()
            .any(|conflict| {
                conflict.item_id == item_id
                    && conflict.resolution_state == hfdrive_state::ConflictResolution::Unresolved
            });
        let evidence = crate::sync::apply::free_space_evidence(
            &self.state,
            self.config.connection_id,
            item_id,
            item.content_version_id,
            observation.0,
            conflicts_open,
        )
        .await;
        let path = registry_path(&self.state, self.config.connection_id, item_id)
            .await
            .ok_or(PublishError::LocalApply("item has no local path"))?;
        match crate::sync::apply::free_space(&self.config.root.join(&path), &evidence)
            .map_err(PublishError::LocalApply)?
        {
            hfdrive_windows::cfapi::ops::GuardOutcome::Applied { .. } => Ok(()),
            hfdrive_windows::cfapi::ops::GuardOutcome::Mismatch(_) => {
                Err(PublishError::LocalApply("free-space preconditions changed"))
            }
        }
    }

    /// Journals the selective-sync exclusion of a root and every descendant
    /// atomically. Any dirty or pin-requested member refuses exclusion before
    /// any flag changes; neither exclusion nor inclusion publishes deletions.
    pub async fn set_excluded(&self, item_id: ItemId, excluded: bool) -> Result<(), PublishError> {
        let _selection = self.selection.lock().await;
        if !self
            .state
            .set_subtree_excluded(self.config.connection_id, item_id, excluded)
            .await?
        {
            return Err(PublishError::LocalApply(
                "dirty or pinned content must be resolved before exclusion",
            ));
        }
        if !excluded {
            self.scan_requested.store(true, Ordering::Release);
            self.reconcile_requested.store(true, Ordering::Release);
        }
        Ok(())
    }

    /// Clears every parked retry timer so the next drive re-attempts at once.
    /// Whichever durable state an entry holds, its retry classification and
    /// deadline are gone after this call: a parked publication is re-parked
    /// as unresolved (its state step also clears the stale attempt errors),
    /// and any other state — which no `PublishUnknown` edge can carry — has
    /// its retry columns dropped directly.
    pub async fn retry_now(&self) -> Result<(), PublishError> {
        let entries = self
            .state
            .list_outbox(self.config.connection_id, None, u32::MAX)
            .await?;
        for entry in entries {
            if entry.retry_class == hfdrive_state::RetryClass::None
                && entry.next_attempt_at_ms.is_none()
            {
                continue;
            }
            let re_parked = self
                .state
                .transition_outbox(
                    self.config.connection_id,
                    entry.operation_id,
                    hfdrive_state::OutboxTransition::PublishUnknown {
                        retry_class: hfdrive_state::RetryClass::None,
                        next_attempt_at_ms: None,
                    },
                )
                .await;
            if re_parked.is_err() {
                // The state machine has no `PublishUnknown` edge out of this
                // state; drop the timer directly instead of leaving the
                // parked schedule in force.
                self.state
                    .clear_outbox_retry(self.config.connection_id, entry.operation_id)
                    .await?;
            }
        }
        Ok(())
    }

    /// Classifies every interrupted journaled action against the real
    /// filesystem at startup (recovery boundary) and returns how many were
    /// requeued as fresh local work.
    pub async fn recover_actions(&self) -> Result<usize, PublishError> {
        let mut actions: std::collections::VecDeque<_> = self
            .state
            .pending_local_actions(self.config.connection_id)
            .await?
            .into_iter()
            .collect();
        crate::sync::plan::order_replay_dependencies(&mut actions);
        let mut requeued = 0;
        for action in &actions {
            if crate::sync::plan::recovery_waits_for_vacating_rename(action, &actions) {
                // The rename has only been classified, not executed. Leave
                // the dependent create pending instead of interpreting the
                // still-resident loser as a foreign winner collision.
                self.state
                    .set_local_action_state(
                        self.config.connection_id,
                        action.action_id,
                        LocalActionState::Pending,
                    )
                    .await?;
                continue;
            }
            let mut probed_path = action.source_path.as_ref().or(action.target_path.as_ref());
            let live = match probed_path {
                Some(path) => recovery_live_state(query_file_state(&self.config.root.join(path)))?,
                None => crate::sync::apply::Probe::Missing,
            };
            // An ancestor rename changes this child's path, not its file
            // identity or USN. Recovery uses the journaled target only after
            // proven source absence; classify_recovered still checks every
            // identity/generation/USN guard before permitting a retry.
            let live = if live == crate::sync::apply::Probe::Missing
                && matches!(
                    action.kind,
                    hfdrive_state::LocalActionKind::UpdatePlaceholder
                        | hfdrive_state::LocalActionKind::DeletePlaceholder
                ) {
                match action
                    .target_path
                    .as_ref()
                    .filter(|target| Some(*target) != action.source_path.as_ref())
                {
                    Some(target) => {
                        probed_path = Some(target);
                        recovery_live_state(query_file_state(&self.config.root.join(target)))?
                    }
                    None => live,
                }
            } else {
                live
            };
            let expected = match (
                action
                    .expected_file_id
                    .as_deref()
                    .and_then(parse_hex_file_id),
                action.expected_generation,
            ) {
                (Some(file_id), Some(generation)) => Some(crate::sync::apply::ExpectedLocal {
                    file_id,
                    volume_serial_number: match &live {
                        crate::sync::apply::Probe::Present(live) => {
                            live.identity.volume_serial_number
                        }
                        crate::sync::apply::Probe::Missing
                        | crate::sync::apply::Probe::Unreadable => 0,
                    },
                    generation,
                    usn: action
                        .expected_usn
                        .and_then(|value| i64::try_from(value).ok()),
                }),
                _ => None,
            };
            let generation = match action.item_id {
                Some(item_id) => self
                    .state
                    .observation(self.config.connection_id, item_id)
                    .await?
                    .map(|observation| observation.generation),
                None => None,
            }
            .or(action.expected_generation)
            .unwrap_or(0);
            let identity = action.item_id.map(|item_id| {
                crate::sync::apply::journaled_identity(
                    self.config.workspace,
                    item_id,
                    action.new_version.or(action.old_version),
                )
            });
            let previous_item = if action.kind == hfdrive_state::LocalActionKind::Rename {
                match action.old_version {
                    Some(version) => {
                        self.state
                            .item_for_version(self.config.connection_id, version)
                            .await?
                    }
                    None => None,
                }
            } else {
                None
            };
            let transfer_identity = crate::sync::plan::capture_transfer_identity(
                &self.state,
                self.config.connection_id,
                action,
            )
            .await?;
            let previous_identity = match transfer_identity {
                Some((original, version)) => Some(crate::sync::apply::journaled_identity(
                    self.config.workspace,
                    original,
                    Some(version),
                )),
                None => previous_item.as_ref().map(|item| {
                    crate::sync::apply::journaled_identity(
                        self.config.workspace,
                        item.item_id,
                        action.old_version,
                    )
                }),
            };
            let target = match (&action.target_path, action.kind) {
                (Some(path), hfdrive_state::LocalActionKind::CreatePlaceholder) => {
                    crate::sync::apply::target_proof(
                        &self.config.root.join(path),
                        expected.as_ref(),
                        generation,
                        identity.as_ref().map(|_| self.config.workspace),
                        identity.as_ref(),
                        true,
                    )
                }
                (Some(path), hfdrive_state::LocalActionKind::Rename) => {
                    crate::sync::apply::target_proof_with_previous(
                        &self.config.root.join(path),
                        expected.as_ref(),
                        generation,
                        identity.as_ref().map(|_| self.config.workspace),
                        identity.as_ref(),
                        previous_identity.as_ref(),
                        false,
                    )
                }
                _ => crate::sync::apply::TargetProof::Missing,
            };
            let installed_update = if action.kind
                == hfdrive_state::LocalActionKind::UpdatePlaceholder
                && action.new_version.is_some()
            {
                action.target_path.as_ref().map(|path| {
                    crate::sync::apply::target_proof(
                        &self.config.root.join(path),
                        expected.as_ref(),
                        generation,
                        identity.as_ref().map(|_| self.config.workspace),
                        identity.as_ref(),
                        true,
                    )
                })
            } else {
                None
            };
            // A first hop that reached the journaled intermediate is not a
            // local deletion. Keep it Pending so the guarded executor can
            // finish the second hop, even though the old USN has advanced.
            let intermediate = if live == crate::sync::apply::Probe::Missing
                && target == crate::sync::apply::TargetProof::Missing
            {
                crate::sync::apply::case_rename_intermediate(action).map(|path| {
                    crate::sync::apply::target_proof_with_previous(
                        &self.config.root.join(path),
                        expected.as_ref(),
                        generation,
                        identity.as_ref().map(|_| self.config.workspace),
                        identity.as_ref(),
                        previous_identity.as_ref(),
                        false,
                    )
                })
            } else {
                None
            };
            let capture_transfer = transfer_identity.is_some()
                || previous_item.as_ref().is_some_and(|previous| {
                    action.kind == hfdrive_state::LocalActionKind::Rename
                        && Some(previous.item_id) != action.item_id
                });
            let combined_rename = action.kind == hfdrive_state::LocalActionKind::Rename
                && action.new_version.is_some()
                && action.old_version != action.new_version
                && !capture_transfer;
            let landed_combined_rename = combined_rename
                && (target == crate::sync::apply::TargetProof::JournaledObject
                    || matches!(
                        intermediate,
                        Some(crate::sync::apply::TargetProof::JournaledObject)
                    ));
            let post_move_proven = if landed_combined_rename {
                let update_id = crate::sync::plan::post_rename_update_id(action.action_id)?;
                match self
                    .state
                    .local_action(self.config.connection_id, update_id)
                    .await?
                {
                    Some(update) => {
                        update.expected_usn.is_some()
                            || matches!(
                                update.state,
                                LocalActionState::Applied | LocalActionState::Recovered
                            )
                    }
                    None => false,
                }
            } else {
                true
            };
            let decision =
                if installed_update == Some(crate::sync::apply::TargetProof::JournaledObject) {
                    // CfUpdatePlaceholder installed the selected identity before
                    // completion was durable. Its post-update USN cannot match the
                    // journaled pre-update value; identity plus the same NTFS
                    // object and generation is the exact completion receipt.
                    crate::sync::apply::RecoveryDecision::Done
                } else if landed_combined_rename && !post_move_proven {
                    // A landed rename without its durable post-move USN cannot
                    // distinguish the move from a later destination edit. Retry
                    // only an untouched source; otherwise preserve the actual
                    // destination as fresh local work instead of accepting it.
                    let source_unchanged = match (&live, expected.as_ref()) {
                        (crate::sync::apply::Probe::Present(state), Some(expected)) => {
                            crate::sync::apply::verify_expected(expected, state, generation)
                        }
                        _ => false,
                    };
                    if source_unchanged {
                        crate::sync::apply::RecoveryDecision::Retry
                    } else {
                        crate::sync::apply::RecoveryDecision::Requeue
                    }
                } else if matches!(
                    intermediate,
                    Some(
                        crate::sync::apply::TargetProof::JournaledObject
                            | crate::sync::apply::TargetProof::Unreadable
                    )
                ) {
                    crate::sync::apply::RecoveryDecision::Retry
                } else {
                    crate::sync::apply::classify_recovered(
                        action.kind,
                        expected.as_ref(),
                        &live,
                        generation,
                        target,
                    )
                };
            match decision {
                crate::sync::apply::RecoveryDecision::Done => {
                    let mut echo = self.echo.lock().await;
                    crate::sync::apply::complete_action(
                        &self.state,
                        action,
                        &self.config.root,
                        LocalActionState::Recovered,
                        &mut echo,
                    )
                    .await?;
                }
                crate::sync::apply::RecoveryDecision::Retry => {
                    self.state
                        .set_local_action_state(
                            self.config.connection_id,
                            action.action_id,
                            LocalActionState::Pending,
                        )
                        .await?;
                }
                crate::sync::apply::RecoveryDecision::PreserveFirst => {
                    let source = probed_path.ok_or(PublishError::LocalApply(
                        "recovery action has no source path to preserve",
                    ))?;
                    crate::sync::apply::preserve_dirty(
                        &self.config.root.join(source),
                        &self.config.recovery_dir,
                        action.action_id,
                    )
                    .map_err(PublishError::LocalApply)?;
                    self.state
                        .set_local_action_state(
                            self.config.connection_id,
                            action.action_id,
                            LocalActionState::Pending,
                        )
                        .await?;
                }
                crate::sync::apply::RecoveryDecision::Requeue => {
                    self.state
                        .set_local_action_state(
                            self.config.connection_id,
                            action.action_id,
                            LocalActionState::Requeued,
                        )
                        .await?;
                    // Requeued is terminal for the interrupted action. Fresh
                    // local work is derived by a complete scan, not by blind
                    // replay and not by leaving the old row pending forever.
                    self.scan_requested.store(true, Ordering::Release);
                    self.reconcile_requested.store(true, Ordering::Release);
                    requeued += 1;
                }
            }
        }
        Ok(requeued)
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn file_name(relative_path: &std::path::Path) -> String {
    relative_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned()
}

/// Only a verified absence is an absent recovery source/target. Metadata
/// failures stay errors so recovery cannot misclassify a live file as gone.
fn recovery_live_state(
    queried: Result<FileState, hfdrive_windows::filesystem::FsError>,
) -> Result<crate::sync::apply::Probe, PublishError> {
    match queried {
        Ok(live) => Ok(crate::sync::apply::Probe::Present(live)),
        Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => {
            Ok(crate::sync::apply::Probe::Missing)
        }
        Err(_) => Err(PublishError::LocalApply(
            "recovery action metadata could not be read",
        )),
    }
}

/// Parses a journaled hex file identity.
fn parse_hex_file_id(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32 {
        return None;
    }
    let mut file_id = [0u8; 16];
    for index in 0..16 {
        file_id[index] = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(file_id)
}

/// Resolves an item's relative path from the durable registry.
pub async fn registry_path(
    state: &AccountStore,
    connection: ConnectionId,
    item_id: ItemId,
) -> Option<PathBuf> {
    let ancestry = state.item_ancestry(connection, item_id).await.ok()?;
    // A valid path starts at a root and remains within the format's depth
    // bound. Cycles/overflows return no path instead of a partial prefix.
    if ancestry.is_empty() || ancestry.len() > 513 || ancestry[0].parent_id.is_some() {
        return None;
    }
    let mut path = PathBuf::new();
    for item in ancestry.iter().skip(1) {
        path.push(&item.name);
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::cfapi_pump::PumpOutcome;

    async fn wait_for_selective_scan(
        runtime: &ConnectionRuntime<crate::sync::test_support::HeadOnlyRemote>,
    ) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn selective_sync_inclusion_waits_for_stale_scan_evidence() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let item = local_item(&fixture, "excluded.txt").await;
        fixture
            .account
            .bump_observation(fixture.connection, item, Some(31))
            .await
            .unwrap();
        fixture
            .account
            .set_observation_flags(
                fixture.connection,
                item,
                ObservationFlags {
                    dirty: Some(false),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let (runtime, _) = unlink_runtime(&fixture);
        runtime.set_excluded(item, true).await.unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *runtime.scan_deletion_gate.lock().unwrap() = Some((reached_tx, resume_rx));
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .unwrap()
            .unwrap();

        // The completed scan has read the old nonzero generation, but has
        // not yet classified absence. Inclusion cannot reset that evidence
        // underneath the scan's classification and intent persistence.
        let inclusion = runtime.set_excluded(item, false);
        tokio::pin!(inclusion);
        tokio::select! {
            biased;
            result = &mut inclusion => panic!("inclusion crossed the scan evidence boundary: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        let old = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert!(old.excluded);
        assert_eq!(old.generation, 1);
        resume_tx.send(()).unwrap();
        inclusion.await.unwrap();
        wait_for_selective_scan(&runtime).await;
        let included = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert!(!included.excluded);
        assert_eq!(included.generation, 0);
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_clean_reincluded_presence_allows_genuine_deletion() {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use hfdrive_windows::filesystem::WatchAction;
        let fixture = crate::sync::test_support::connection_fixture().await;
        let item = local_item(&fixture, "retained.txt").await;
        let path = fixture.root.join("retained.txt");
        std::fs::write(&path, b"retained committed bytes").unwrap();
        let (runtime, _) = unlink_runtime(&fixture);
        runtime.set_excluded(item, true).await.unwrap();
        runtime.set_excluded(item, false).await.unwrap();
        let usn = u64::try_from(query_file_state(&path).unwrap().usn.unwrap()).unwrap();
        // Rebind provider-observed metadata without treating it as an edit.
        fixture
            .account
            .update_observed_usn(fixture.connection, item, 0, usn)
            .await
            .unwrap();
        runtime
            .ingest_observations(ObservationBatch {
                observations: vec![RawObservation {
                    relative_path: "retained.txt".into(),
                    action: WatchAction::Modified,
                }],
                rescan_required: false,
            })
            .await
            .unwrap();
        let present = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(present.generation, 1);
        assert_eq!(present.observed_usn, Some(usn));
        assert!(!present.dirty);
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );

        std::fs::remove_file(&path).unwrap();
        runtime
            .ingest_observations(ObservationBatch {
                observations: vec![RawObservation {
                    relative_path: "retained.txt".into(),
                    action: WatchAction::Removed,
                }],
                rescan_required: false,
            })
            .await
            .unwrap();
        runtime.start_observer().await;
        wait_for_selective_scan(&runtime).await;
        let entries = fixture
            .account
            .list_outbox(fixture.connection, None, 100)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(
            matches!(parse_intent(&entries[0]).unwrap(), SyncIntent::Delete { item_id } if item_id == *item.as_uuid())
        );
        assert_eq!(entries[0].observed_generation, 2);
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_materialized_evidence_preserves_newer_dirty_work() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let item = local_item(&fixture, "materialized.txt").await;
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
        fixture
            .account
            .set_observation_flags(
                fixture.connection,
                item,
                ObservationFlags {
                    dirty: Some(true),
                    pin_requested: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .record_materialized(fixture.connection, item, Some(41))
                .await
                .unwrap()
        );
        let present = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(present.generation, 1);
        assert_eq!(present.observed_usn, Some(41));
        assert!(!present.dirty);
        assert!(present.pin_requested);
        let newer = fixture
            .account
            .bump_observation(fixture.connection, item, Some(42))
            .await
            .unwrap();
        assert!(
            !fixture
                .account
                .record_materialized(fixture.connection, item, Some(43))
                .await
                .unwrap()
        );
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap(),
            Some(newer)
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_materialized_action_restores_deletion_evidence_and_retries_record_failure()
     {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use hfdrive_windows::filesystem::WatchAction;
        for fail_record in [false, true] {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let action = journaled_echo_action(&fixture, "before.txt", Some("after.txt")).await;
            let item = action.item_id.unwrap();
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
            let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
                .account(fixture.account.account_key())
                .database();
            let raw = rusqlite::Connection::open(database).unwrap();
            if fail_record {
                raw.execute_batch(
                    "CREATE TRIGGER fail_materialized BEFORE UPDATE OF generation ON local_observations
                     WHEN OLD.generation = 0 AND NEW.generation = 1
                     BEGIN SELECT RAISE(FAIL, 'materialization record interrupted'); END;",
                ).unwrap();
            }
            let (runtime, cancel) = unlink_runtime(&fixture);
            let result =
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await;
            if fail_record {
                assert!(result.is_err());
                assert_eq!(
                    fixture
                        .account
                        .local_action(fixture.connection, action.action_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .state,
                    LocalActionState::Pending
                );
                assert_eq!(
                    fixture
                        .account
                        .observation(fixture.connection, item)
                        .await
                        .unwrap()
                        .unwrap()
                        .generation,
                    0
                );
                assert!(fixture.root.join("after.txt").exists());
                raw.execute_batch("DROP TRIGGER fail_materialized;")
                    .unwrap();
                assert_eq!(runtime.recover_actions().await.unwrap(), 0);
                assert_eq!(
                    fixture
                        .account
                        .local_action(fixture.connection, action.action_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .state,
                    LocalActionState::Recovered
                );
            } else {
                assert_eq!(result.unwrap().applied, 1);
            }
            let present = fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(present.generation, 1);
            assert!(!present.dirty);
            assert_eq!(
                present.observed_usn,
                query_file_state(&fixture.root.join("after.txt"))
                    .unwrap()
                    .usn
                    .map(|usn| u64::try_from(usn).unwrap())
            );
            let mut record = fixture
                .account
                .item(fixture.connection, item)
                .await
                .unwrap()
                .unwrap();
            record.name = "after.txt".to_owned();
            record.name_key = record.name.clone();
            fixture.account.upsert_item(record).await.unwrap();

            std::fs::remove_file(fixture.root.join("after.txt")).unwrap();
            runtime
                .ingest_observations(ObservationBatch {
                    observations: vec![RawObservation {
                        relative_path: "after.txt".into(),
                        action: WatchAction::Removed,
                    }],
                    rescan_required: false,
                })
                .await
                .unwrap();
            runtime.start_observer().await;
            wait_for_selective_scan(&runtime).await;
            let entries = fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap();
            assert_eq!(entries.len(), 1);
            assert!(
                matches!(parse_intent(&entries[0]).unwrap(), SyncIntent::Delete { item_id } if item_id == *item.as_uuid())
            );
            assert_eq!(entries[0].observed_generation, 2);
            drop(raw);
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn selective_sync_action_completion_is_atomic_on_failure_and_after_reopen() {
        for completion in [LocalActionState::Applied, LocalActionState::Recovered] {
            let mut fixture = crate::sync::test_support::connection_fixture().await;
            let action = journaled_echo_action(&fixture, "before.txt", Some("after.txt")).await;
            let item = action.item_id.unwrap();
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
            let paths = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"));
            let account_key = fixture.account.account_key();
            let raw = rusqlite::Connection::open(paths.account(account_key).database()).unwrap();
            raw.execute_batch(
                "CREATE TRIGGER fail_action_completion BEFORE UPDATE OF state ON local_actions
                 WHEN NEW.state IN ('applied', 'recovered')
                 BEGIN SELECT RAISE(FAIL, 'action completion interrupted'); END;",
            )
            .unwrap();
            let (runtime, cancel) = unlink_runtime(&fixture);
            assert!(
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await
                    .is_err()
            );
            assert!(fixture.root.join("after.txt").exists());
            assert!(!fixture.root.join("before.txt").exists());
            let unchanged = fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                unchanged.generation, 0,
                "the failed action update must roll back presence evidence"
            );
            assert_eq!(unchanged.observed_usn, None);
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );

            // Recovery must still prove the original generation-zero target,
            // rather than requeueing a now-missing source as a local deletion.
            assert!(runtime.recover_actions().await.is_err());
            assert_eq!(
                fixture
                    .account
                    .observation(fixture.connection, item)
                    .await
                    .unwrap(),
                Some(unchanged)
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );
            raw.execute_batch("DROP TRIGGER fail_action_completion;")
                .unwrap();
            if completion == LocalActionState::Recovered {
                assert_eq!(runtime.recover_actions().await.unwrap(), 0);
            } else {
                // The guarded rename already succeeded; retry only its
                // durable completion, not the filesystem effect.
                let mut echo = runtime.echo.lock().await;
                crate::sync::apply::complete_action(
                    &fixture.account,
                    &action,
                    &fixture.root,
                    completion,
                    &mut echo,
                )
                .await
                .unwrap();
            }
            let current_usn = query_file_state(&fixture.root.join("after.txt"))
                .unwrap()
                .usn
                .and_then(|usn| u64::try_from(usn).ok());
            drop(raw);
            runtime.disconnect().await.unwrap();
            drop(runtime);
            fixture.state.close().await.unwrap();
            fixture.state = hfdrive_state::StateStore::open(paths).await.unwrap();
            fixture.account = fixture.state.open_account(account_key).await.unwrap();
            let present = fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(present.generation, 1);
            assert_eq!(present.observed_usn, current_usn);
            assert!(!present.dirty);
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                completion
            );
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
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn ordinary_rename_completion_failure_retries_executor_without_delete() {
        for drift in ["unchanged", "foreign_target", "newer_generation"] {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let item = local_item(&fixture, "before.txt").await;
            std::fs::write(fixture.root.join("before.txt"), b"committed provider bytes").unwrap();
            let original = query_file_state(&fixture.root.join("before.txt")).unwrap();
            let usn = u64::try_from(
                original
                    .usn
                    .expect("the NTFS regression requires a real USN"),
            )
            .unwrap();
            let observation = fixture
                .account
                .bump_observation(fixture.connection, item, Some(usn))
                .await
                .unwrap();
            let operation = OperationId::new();
            fixture
                .account
                .record_observed_work(
                    None,
                    intent_entry(
                        fixture.connection,
                        operation,
                        Some(item),
                        None,
                        None,
                        observation.generation,
                        &SyncIntent::Move {
                            item_id: *item.as_uuid(),
                            parent_id: *fixture.root_item.as_uuid(),
                            name: "after.txt".to_owned(),
                        },
                    )
                    .unwrap(),
                    None,
                )
                .await
                .unwrap();
            let candidate = hfdrive_core::ids::CommitId::new();
            for transition in [
                hfdrive_state::OutboxTransition::MetadataReady {
                    candidate_commit: candidate,
                    candidate_head_json: serde_json::json!({}),
                    expected_etag: "\"fixture\"".to_owned(),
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
            fixture
                .account
                .set_baseline(
                    fixture.connection,
                    hfdrive_state::BaselineKind::Applied,
                    Some(candidate),
                )
                .await
                .unwrap();
            let expected_generation = fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap()
                .generation;
            let action = fixture
                .account
                .record_local_action(hfdrive_state::LocalAction {
                    connection_id: fixture.connection,
                    action_id: hfdrive_core::ids::ActionId::new(),
                    item_id: Some(item),
                    kind: hfdrive_state::LocalActionKind::Rename,
                    expected_file_id: Some(
                        original
                            .identity
                            .file_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect(),
                    ),
                    expected_generation: Some(expected_generation),
                    expected_usn: Some(usn),
                    old_version: None,
                    new_version: None,
                    source_path: Some("before.txt".into()),
                    target_path: Some("after.txt".into()),
                    recovery_path: None,
                    state: LocalActionState::Pending,
                })
                .await
                .unwrap();
            let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
                .account(fixture.account.account_key())
                .database();
            let raw = rusqlite::Connection::open(database).unwrap();
            raw.execute_batch(
                "CREATE TRIGGER fail_action_completion BEFORE UPDATE OF state ON local_actions
                 WHEN NEW.state = 'applied'
                 BEGIN SELECT RAISE(FAIL, 'action completion interrupted'); END;",
            )
            .unwrap();
            let (runtime, cancel) = unlink_runtime(&fixture);
            let ctx = runtime.round_context(&cancel);
            // Run the production pass through the real rename and a failed
            // durable completion. No recovery/complete_action shortcut is used.
            runtime.apply_pass(&ctx).await;
            assert!(!fixture.root.join("before.txt").exists());
            let moved = query_file_state(&fixture.root.join("after.txt")).unwrap();
            assert_eq!(moved.identity.file_id, original.identity.file_id);
            assert_ne!(moved.usn, original.usn, "the rename advances its own USN");
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );
            assert_eq!(
                fixture
                    .account
                    .outbox_entry(fixture.connection, operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::LocalApplyPending
            );

            match drift {
                "foreign_target" => {
                    std::fs::rename(
                        fixture.root.join("after.txt"),
                        fixture.root.join("preserved.txt"),
                    )
                    .unwrap();
                    std::fs::write(fixture.root.join("after.txt"), b"unrelated target bytes")
                        .unwrap();
                }
                "newer_generation" => {
                    std::fs::write(fixture.root.join("after.txt"), b"new local bytes").unwrap();
                    fixture
                        .account
                        .bump_observation(fixture.connection, item, None)
                        .await
                        .unwrap();
                }
                _ => {}
            }
            let preserved = std::fs::read(fixture.root.join("after.txt")).unwrap();
            raw.execute_batch("DROP TRIGGER fail_action_completion;")
                .unwrap();
            runtime.apply_pass(&ctx).await;
            let completed = drift == "unchanged";
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                if completed {
                    LocalActionState::Applied
                } else {
                    LocalActionState::Requeued
                },
                "{drift}"
            );
            let entries = fixture
                .account
                .list_outbox(fixture.connection, None, u32::MAX)
                .await
                .unwrap();
            assert_eq!(
                entries.len(),
                1,
                "retry must not manufacture a replacement Delete: {drift}"
            );
            assert_eq!(entries[0].operation_id, operation);
            assert!(matches!(
                parse_intent(&entries[0]).unwrap(),
                SyncIntent::Move { .. }
            ));
            assert_eq!(
                entries[0].state,
                if completed {
                    OutboxState::Complete
                } else {
                    OutboxState::LocalApplyPending
                },
                "{drift}"
            );
            assert_eq!(
                std::fs::read(fixture.root.join("after.txt")).unwrap(),
                preserved
            );
            if completed {
                assert_eq!(
                    query_file_state(&fixture.root.join("after.txt"))
                        .unwrap()
                        .usn,
                    moved.usn,
                    "AlreadyMoved acknowledges the landed rename without another mutation"
                );
                runtime.apply_pass(&ctx).await;
                assert!(
                    fixture
                        .account
                        .list_active_outbox(fixture.connection, u32::MAX)
                        .await
                        .unwrap()
                        .is_empty()
                );
            } else {
                assert!(
                    fixture
                        .account
                        .observation(fixture.connection, item)
                        .await
                        .unwrap()
                        .unwrap()
                        .dirty
                );
            }
            drop(raw);
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    async fn selective_sync_items(
        fixture: &crate::sync::test_support::TestConnection,
    ) -> [ItemId; 4] {
        use hfdrive_state::ItemKind::{Directory, File};
        let ids = [ItemId::new(), ItemId::new(), ItemId::new(), ItemId::new()];
        for (item_id, parent_id, name, kind) in [
            (ids[0], fixture.root_item, "selected", Directory),
            (ids[1], ids[0], "nested", Directory),
            (ids[2], ids[1], "leaf.txt", File),
            (ids[3], fixture.root_item, "outside.txt", File),
        ] {
            fixture
                .account
                .upsert_item(hfdrive_state::ItemRecord {
                    connection_id: fixture.connection,
                    item_id,
                    parent_id: Some(parent_id),
                    name: name.to_owned(),
                    name_key: name.to_owned(),
                    kind,
                    revision: OperationId::new(),
                    content_version_id: None,
                    deleted: false,
                    metadata_json: serde_json::json!({}),
                })
                .await
                .unwrap();
        }
        ids
    }

    #[tokio::test]
    async fn selective_sync_refuses_dirty_descendant_without_partial_transition() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let [selected, nested, leaf, outside] = selective_sync_items(&fixture).await;
        let dirty = fixture
            .account
            .bump_observation(fixture.connection, leaf, Some(17))
            .await
            .unwrap();
        let (runtime, _) = unlink_runtime(&fixture);

        assert!(matches!(
            runtime.set_excluded(selected, true).await,
            Err(PublishError::LocalApply(
                "dirty or pinned content must be resolved before exclusion"
            ))
        ));
        for item in [selected, nested, outside] {
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, item)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, leaf)
                .await
                .unwrap(),
            Some(dirty)
        );
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_refuses_pin_requested_descendant_without_partial_transition() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let [selected, nested, leaf, outside] = selective_sync_items(&fixture).await;
        fixture
            .account
            .bump_observation(fixture.connection, leaf, Some(23))
            .await
            .unwrap();
        let pinned = fixture
            .account
            .set_observation_flags(
                fixture.connection,
                leaf,
                ObservationFlags {
                    dirty: Some(false),
                    pin_requested: Some(true),
                    pin_complete: Some(false),
                    ..ObservationFlags::default()
                },
            )
            .await
            .unwrap();
        let (runtime, _) = unlink_runtime(&fixture);

        assert!(matches!(
            runtime.set_excluded(selected, true).await,
            Err(PublishError::LocalApply(
                "dirty or pinned content must be resolved before exclusion"
            ))
        ));
        for item in [selected, nested, outside] {
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, item)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, leaf)
                .await
                .unwrap(),
            Some(pinned)
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_nested_exclusion_and_inclusion_persist_after_reopen() {
        use crate::sync::test_support::connection_fixture;
        let mut fixture = connection_fixture().await;
        let [selected, nested, leaf, outside] = selective_sync_items(&fixture).await;
        fixture
            .account
            .bump_observation(fixture.connection, leaf, Some(71))
            .await
            .unwrap();
        let mut expected_leaf = fixture
            .account
            .set_observation_flags(
                fixture.connection,
                leaf,
                ObservationFlags {
                    dirty: Some(false),
                    ..ObservationFlags::default()
                },
            )
            .await
            .unwrap();
        fixture
            .account
            .bump_observation(fixture.connection, outside, Some(81))
            .await
            .unwrap();
        let expected_outside = fixture
            .account
            .set_observation_flags(
                fixture.connection,
                outside,
                ObservationFlags {
                    pin_requested: Some(true),
                    ..ObservationFlags::default()
                },
            )
            .await
            .unwrap();
        let original_items = fixture
            .account
            .list_all_items(fixture.connection, true)
            .await
            .unwrap();
        let paths = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"));
        let account_key = fixture.account.account_key();

        for excluded in [true, false, true, false] {
            let (runtime, _) = unlink_runtime(&fixture);
            runtime.set_excluded(selected, excluded).await.unwrap();
            runtime.set_excluded(selected, excluded).await.unwrap();
            runtime.disconnect().await.unwrap();
            drop(runtime);
            fixture.state.close().await.unwrap();
            fixture.state = hfdrive_state::StateStore::open(paths.clone())
                .await
                .unwrap();
            fixture.account = fixture.state.open_account(account_key).await.unwrap();

            for item in [selected, nested] {
                let observation = fixture
                    .account
                    .observation(fixture.connection, item)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(observation.excluded, excluded);
                assert_eq!(observation.generation, 0);
                assert!(!observation.dirty && !observation.pin_requested);
            }
            expected_leaf.excluded = excluded;
            if !excluded {
                expected_leaf.generation = 0;
                expected_leaf.observed_usn = None;
            }
            assert_eq!(
                fixture
                    .account
                    .observation(fixture.connection, leaf)
                    .await
                    .unwrap()
                    .as_ref(),
                Some(&expected_leaf)
            );
            assert_eq!(
                fixture
                    .account
                    .observation(fixture.connection, outside)
                    .await
                    .unwrap()
                    .as_ref(),
                Some(&expected_outside)
            );
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, fixture.root_item)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                fixture
                    .account
                    .list_all_items(fixture.connection, true)
                    .await
                    .unwrap(),
                original_items
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_failed_transition_rolls_back_every_descendant() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let [selected, nested, leaf, _] = selective_sync_items(&fixture).await;
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();
        let raw = rusqlite::Connection::open(database).unwrap();
        let (runtime, _) = unlink_runtime(&fixture);
        for excluded in [true, false] {
            // FAIL retains earlier rows from this SQL statement unless the
            // enclosing account transaction rolls back. Reject the second
            // row regardless of the recursive query's traversal order.
            raw.execute_batch(
                "CREATE TRIGGER fail_selective_sync BEFORE INSERT ON local_observations
                 WHEN EXISTS (
                     SELECT 1 FROM local_observations
                     WHERE connection_id = NEW.connection_id AND excluded = NEW.excluded
                 )
                 BEGIN SELECT RAISE(FAIL, 'selective sync interrupted'); END;",
            )
            .unwrap();
            assert!(runtime.set_excluded(selected, excluded).await.is_err());
            for item in [selected, nested, leaf] {
                let observation = fixture
                    .account
                    .observation(fixture.connection, item)
                    .await
                    .unwrap();
                if excluded {
                    assert!(observation.is_none());
                } else {
                    assert!(observation.unwrap().excluded);
                }
            }
            raw.execute_batch("DROP TRIGGER fail_selective_sync;")
                .unwrap();
            runtime.set_excluded(selected, excluded).await.unwrap();
        }
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        drop(raw);
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_exclusion_never_queues_deletions_from_notifications_or_scan() {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use crate::sync::test_support::connection_fixture;
        use hfdrive_windows::filesystem::WatchAction;
        let fixture = connection_fixture().await;
        let [selected, nested, leaf, _] = selective_sync_items(&fixture).await;
        let (runtime, _) = unlink_runtime(&fixture);
        runtime.set_excluded(selected, true).await.unwrap();
        runtime
            .ingest_observations(ObservationBatch {
                observations: ["selected", "selected/nested", "selected/nested/leaf.txt"]
                    .into_iter()
                    .map(|path| RawObservation {
                        relative_path: PathBuf::from(path),
                        action: WatchAction::Removed,
                    })
                    .collect(),
                rescan_required: false,
            })
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );

        // The local subtree is absent. A completed discovery must honor the
        // durable exclusion even without a pending watcher notification.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            fixture
                .account
                .scan_state(fixture.connection)
                .await
                .unwrap()
                .unwrap()
                .may_infer_deletion()
        );
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        for item in [selected, nested, leaf] {
            let observation = fixture
                .account
                .observation(fixture.connection, item)
                .await
                .unwrap()
                .unwrap();
            assert!(observation.excluded && !observation.dirty);
            assert_eq!(observation.generation, 0);
            assert!(
                !fixture
                    .account
                    .item(fixture.connection, item)
                    .await
                    .unwrap()
                    .unwrap()
                    .deleted
            );
        }
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn selective_sync_reinclusion_materializes_missing_descendants_without_deletions() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        use hfdrive_core::reconcile::{CatalogView, ItemState, LocalActionKind};
        use hfdrive_core::storage::Sha256Digest;
        let fixture = connection_fixture().await;
        let selected = ItemId::new();
        let nested = ItemId::new();
        let leaf = ItemId::new();
        let version = VersionId::new();
        let revision = OperationId::new();
        let bytes = b"committed bytes";
        let digest = Sha256Digest::of(bytes);
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = vec![
            root.clone(),
            ItemRecord {
                item_id: selected,
                parent_id: Some(fixture.root_item),
                name: "selected".to_owned(),
                ..root.clone()
            },
            ItemRecord {
                item_id: nested,
                parent_id: Some(selected),
                name: "nested".to_owned(),
                ..root.clone()
            },
            ItemRecord {
                item_id: leaf,
                parent_id: Some(nested),
                name: "leaf.txt".to_owned(),
                kind: ItemKind::File,
                content_version_id: Some(version),
                ..root
            },
        ];
        for record in &records {
            let content = record
                .content_version_id
                .map(|_| (digest, bytes.len() as u64));
            fixture
                .account
                .upsert_item(plan::registry_item(
                    fixture.connection,
                    record,
                    content.map(|value| value.0),
                    content.map(|value| value.1),
                    None,
                ))
                .await
                .unwrap();
            fixture
                .account
                .bump_observation(fixture.connection, record.item_id, Some(91))
                .await
                .unwrap();
            fixture
                .account
                .set_observation_flags(
                    fixture.connection,
                    record.item_id,
                    ObservationFlags {
                        dirty: Some(false),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        let commit = hfdrive_core::ids::CommitId::new();
        plan::record_common_bases(&fixture.account, fixture.connection, commit, &records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(commit),
            )
            .await
            .unwrap();
        let sealed = fixture
            .account
            .list_common_bases(fixture.connection, commit)
            .await
            .unwrap();
        std::fs::create_dir_all(fixture.root.join("selected/nested")).unwrap();
        std::fs::write(fixture.root.join("selected/nested/leaf.txt"), bytes).unwrap();
        let (runtime, _) = unlink_runtime(&fixture);

        runtime.set_excluded(fixture.root_item, true).await.unwrap();
        std::fs::remove_dir_all(fixture.root.join("selected")).unwrap();
        runtime
            .set_excluded(fixture.root_item, false)
            .await
            .unwrap();
        for record in &records {
            let observation = fixture
                .account
                .observation(fixture.connection, record.item_id)
                .await
                .unwrap()
                .unwrap();
            assert!(!observation.excluded);
            assert_eq!(observation.generation, 0);
            assert_eq!(observation.observed_usn, None);
        }
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            fixture
                .account
                .scan_state(fixture.connection)
                .await
                .unwrap()
                .unwrap()
                .may_infer_deletion()
        );
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );

        let remote = Arc::new(
            CatalogView::new(
                sealed
                    .iter()
                    .map(|row| {
                        let record =
                            hfdrive_core::format::from_item_record_bytes(row.item_json.as_bytes())
                                .unwrap();
                        let content = record
                            .content_version_id
                            .map(|_| (digest, bytes.len() as u64));
                        ItemState::from_record(
                            &record,
                            content.map(|value| value.0),
                            content.map(|value| value.1),
                        )
                        .unwrap()
                    })
                    .collect(),
            )
            .unwrap(),
        );
        let missing =
            plan::missing_materializations(&fixture.account, fixture.connection, &fixture.root)
                .await
                .unwrap();
        let base = plan::materialization_base(remote.clone(), missing).unwrap();
        let sources = plan::PlanSources {
            base,
            remote,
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
        assert!(planned.plan.remote_ops.is_empty());
        assert_eq!(planned.plan.local_actions.len(), 3);
        let mut facts = std::collections::HashMap::new();
        for action in &planned.plan.local_actions {
            assert_eq!(action.action, LocalActionKind::CreatePlaceholder);
            assert!(action.expected.is_none());
            assert!(!action.target.as_ref().unwrap().deleted);
            if action.item_id == leaf {
                assert_eq!(
                    action.target.as_ref().unwrap().content_version_id,
                    Some(version)
                );
            }
            facts.insert(
                action.action_id,
                plan::ActionFacts {
                    source_path: None,
                    target_path: Some(
                        registry_path(&fixture.account, fixture.connection, action.item_id)
                            .await
                            .unwrap(),
                    ),
                    expected_file_id: None,
                    expected_generation: None,
                    expected_usn: None,
                },
            );
        }
        plan::persist_plan_records(&fixture.account, fixture.connection, &planned.plan, &facts)
            .await
            .unwrap();
        let actions = fixture
            .account
            .pending_local_actions(fixture.connection)
            .await
            .unwrap();
        assert_eq!(actions.len(), 3);
        assert!(
            actions
                .iter()
                .all(|action| action.kind == hfdrive_state::LocalActionKind::CreatePlaceholder)
        );
        assert_eq!(
            fixture
                .account
                .list_common_bases(fixture.connection, commit)
                .await
                .unwrap(),
            sealed
        );
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn startup_discovery_queues_an_existing_file_and_rolls_back_failed_work() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        std::fs::write(
            fixture.root.join("already-here.txt"),
            b"recover these local bytes",
        )
        .unwrap();
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            HeadOnlyRemote {
                head: None,
                ..Default::default()
            },
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        // The successful discovery clears exactly its own startup sentinel.
        // No ordinary round has been observed on this connection and no
        // listing ever ran: the truthful projection is the unstarted-inventory
        // state — pending evidence — never the incomplete-walk failure
        // message and never a clean one that would read as up to date.
        let health = runtime.health().await;
        assert!(!health.ordinary_current);
        assert!(!health.ordinary_incomplete);
        assert_ne!(
            health.last_error.as_ref().map(HealthError::message),
            Some(ConnectionRuntime::<HeadOnlyRemote>::LOCAL_DISCOVERY_STARTING),
            "a successful local discovery never leaves the startup sentinel sticky"
        );
        assert_eq!(
            health.last_error,
            Some(HealthError::InventoryUnstarted),
            "before any listing runs the discovery projects unstarted evidence, never a failed walk"
        );
        let entries = fixture
            .account
            .list_outbox(fixture.connection, None, 100)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert!(
            matches!(parse_intent(entry).unwrap(), SyncIntent::Create { name, .. } if name == "already-here.txt")
        );
        let item_id = entry.item_id.unwrap();
        let item = fixture
            .account
            .item(fixture.connection, item_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(item.parent_id, Some(fixture.root_item));
        assert_eq!(item.name, "already-here.txt");
        let observation = fixture
            .account
            .observation(fixture.connection, item_id)
            .await
            .unwrap()
            .unwrap();
        assert!(observation.dirty);
        let mut replacement = item.clone();
        replacement.name = "must-not-survive.txt".to_owned();
        assert!(
            fixture
                .account
                .record_observed_work(Some(replacement), entry.clone(), None)
                .await
                .is_err()
        );
        assert_eq!(
            fixture
                .account
                .item(fixture.connection, item_id)
                .await
                .unwrap(),
            Some(item)
        );
        assert_eq!(
            fixture
                .account
                .observation(fixture.connection, item_id)
                .await
                .unwrap(),
            Some(observation)
        );
        assert_eq!(
            std::fs::read(fixture.root.join("already-here.txt")).unwrap(),
            b"recover these local bytes"
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn startup_defers_winner_create_until_vacating_rename_can_run() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        std::fs::write(fixture.root.join("same.txt"), b"captured loser").unwrap();
        let original = local_item(&fixture, "same.txt").await;
        let winner = local_item(&fixture, "same.txt").await;
        let live = query_file_state(&fixture.root.join("same.txt")).unwrap();
        let rename_id = hfdrive_core::ids::ActionId::new();
        let create_id = hfdrive_core::ids::ActionId::new();
        for action in [
            hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: rename_id,
                item_id: Some(original),
                kind: hfdrive_state::LocalActionKind::Rename,
                expected_file_id: Some(hex::encode(live.identity.file_id)),
                expected_generation: Some(0),
                expected_usn: live.usn.and_then(|usn| u64::try_from(usn).ok()),
                old_version: None,
                new_version: None,
                source_path: Some(PathBuf::from("same.txt")),
                target_path: Some(PathBuf::from("conflict.txt")),
                recovery_path: None,
                state: LocalActionState::InProgress,
            },
            hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: create_id,
                item_id: Some(winner),
                kind: hfdrive_state::LocalActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: None,
                new_version: Some(VersionId::new()),
                source_path: None,
                target_path: Some(PathBuf::from("same.txt")),
                recovery_path: None,
                state: LocalActionState::InProgress,
            },
        ] {
            fixture.account.record_local_action(action).await.unwrap();
        }
        let (runtime, cancel) = unlink_runtime(&fixture);
        assert_eq!(
            runtime.recover_actions().await.unwrap(),
            0,
            "neither journaled action ran, so neither becomes fresh local work"
        );
        for action_id in [rename_id, create_id] {
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );
        }
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "the still-resident loser is not recorded as a fresh local create"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("same.txt")).unwrap(),
            b"captured loser"
        );
        let context = runtime.round_context(&cancel);
        let attempted = crate::sync::publish::execute_pending_actions(&context).await;
        assert!(
            matches!(
                attempted,
                Err(PublishError::LocalApply("placeholder creation failed"))
            ),
            "the unregistered test root cannot complete native placeholder creation: {attempted:?}"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("conflict.txt")).unwrap(),
            b"captured loser",
            "the next round vacates the loser before attempting the winner create"
        );
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, rename_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Applied
        );
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, create_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Pending
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty(),
            "the next round still records no fresh loser creation"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn startup_accepts_landed_transfer_with_pre_transfer_inline_identity() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        std::fs::write(fixture.root.join("same.txt"), b"captured edit").unwrap();
        let original = local_item(&fixture, "same.txt").await;
        let copy = local_item(&fixture, "conflict.txt").await;
        let base_version = VersionId::new();
        let captured_version = VersionId::new();
        let mut original_record = fixture
            .account
            .item(fixture.connection, original)
            .await
            .unwrap()
            .unwrap();
        original_record.content_version_id = Some(VersionId::new());
        fixture.account.upsert_item(original_record).await.unwrap();
        let mut copy_record = fixture
            .account
            .item(fixture.connection, copy)
            .await
            .unwrap()
            .unwrap();
        copy_record.content_version_id = Some(captured_version);
        fixture.account.upsert_item(copy_record).await.unwrap();
        let before = query_file_state(&fixture.root.join("same.txt")).unwrap();
        let capture_operation = OperationId::new();
        let action_id = ActionId::from_uuid(uuid::Uuid::new_v5(
            fixture.workspace.as_uuid(),
            &[
                capture_operation.as_bytes().as_slice(),
                copy.as_bytes().as_slice(),
                b"rename",
                captured_version.as_bytes().as_slice(),
            ]
            .concat(),
        ))
        .unwrap();
        let version_body = crate::sync::test_support::version_content_metadata(
            fixture.workspace,
            captured_version,
            b"captured edit",
        );
        let version = hfdrive_core::format::from_version_bytes(&version_body).unwrap();
        let mut capture = intent_entry(
            fixture.connection,
            capture_operation,
            Some(original),
            None,
            None,
            1,
            &SyncIntent::Content {
                item_id: *original.as_uuid(),
                content: PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *captured_version.as_uuid(),
                    modified_at: "2026-12-07T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        capture.base_json = Some(
            String::from_utf8(
                hfdrive_core::format::to_item_record_bytes(&hfdrive_core::format::ItemRecord {
                    item_id: original,
                    parent_id: Some(fixture.root_item),
                    name: "same.txt".to_owned(),
                    kind: hfdrive_core::format::ItemKind::File,
                    item_revision: capture_operation,
                    content_version_id: Some(base_version),
                    deleted: false,
                    content_operation: capture_operation,
                    location_operation: capture_operation,
                    deletion_operation: None,
                })
                .unwrap(),
            )
            .unwrap(),
        );
        capture.object_ref = Some(hfdrive_core::storage::ObjectRef {
            key: version.object_key,
            sha256: version.sha256,
            size: version.size,
            xet_file_id: version.xet_file_id.unwrap(),
        });
        capture.state = OutboxState::Observed;
        fixture.account.record_outbox(capture).await.unwrap();
        fixture
            .account
            .record_conflict(hfdrive_state::ConflictRecord {
                connection_id: fixture.connection,
                conflict_id: hfdrive_core::ids::ConflictId::new(),
                item_id: original,
                competing_ops: vec![capture_operation],
                revisions_json: serde_json::json!({
                    "preserved_item_id": copy.to_string(),
                }),
                original_names: vec!["same.txt".to_owned()],
                resolution_state: hfdrive_state::ConflictResolution::Unresolved,
                detected_at_ms: None,
            })
            .await
            .unwrap();
        let action = fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(copy),
                kind: hfdrive_state::LocalActionKind::Rename,
                expected_file_id: Some(hex::encode(before.identity.file_id)),
                expected_generation: Some(0),
                expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
                old_version: Some(base_version),
                new_version: Some(captured_version),
                source_path: Some(PathBuf::from("same.txt")),
                target_path: Some(PathBuf::from("conflict.txt")),
                recovery_path: None,
                state: LocalActionState::InProgress,
            })
            .await
            .unwrap();
        let stored_captures = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(stored_captures.len(), 1);
        let stored_capture = &stored_captures[0];
        assert_eq!(
            parse_intent(stored_capture)
                .unwrap()
                .pending_content()
                .and_then(|content| VersionId::from_uuid(content.version_id).ok()),
            Some(captured_version)
        );
        let stored_base = hfdrive_core::format::from_item_record_bytes(
            stored_capture.base_json.as_ref().unwrap().as_bytes(),
        )
        .unwrap();
        assert_eq!(stored_base.item_id, original);
        assert_eq!(stored_base.content_version_id, Some(base_version));
        let stored_conflicts = fixture
            .account
            .list_conflicts(fixture.connection)
            .await
            .unwrap();
        assert_eq!(stored_conflicts.len(), 1);
        assert_eq!(stored_conflicts[0].item_id, original);
        assert_eq!(
            stored_conflicts[0]
                .revisions_json
                .get("preserved_item_id")
                .and_then(|value| value.as_str())
                .and_then(|value| value.parse::<ItemId>().ok()),
            Some(copy)
        );
        assert_eq!(
            crate::sync::plan::capture_transfer_identity(
                &fixture.account,
                fixture.connection,
                &action,
            )
            .await
            .unwrap(),
            Some((original, base_version)),
            "the durable conflict and capture identify the pre-transfer inline identity"
        );
        // The rename landed, but its Applied receipt did not. Capture had only
        // marked the existing placeholder not-in-sync: its inline identity is
        // still original/base, not copy/captured.
        std::fs::rename(
            fixture.root.join("same.txt"),
            fixture.root.join("conflict.txt"),
        )
        .unwrap();
        crate::sync::apply::seams::install_proof_identity(
            &fixture.root.join("conflict.txt"),
            crate::sync::apply::journaled_identity(fixture.workspace, original, Some(base_version)),
        );
        let (runtime, _cancel) = unlink_runtime(&fixture);
        assert_eq!(runtime.recover_actions().await.unwrap(), 0);
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Recovered,
            "the physical NTFS capture proof plus actual inline identity completes the landed move"
        );
        let active = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert!(
            active
                .iter()
                .all(|entry| entry.operation_id == capture_operation),
            "the landed transfer is not requeued as fresh local content"
        );
        fixture.state.close().await.unwrap();
    }

    /// The crash window between `persist_plan_records` durably recording a
    /// remote create-target registry row and its filesystem effects: startup
    /// recovery requeues the refused creation, and discovery must record the
    /// plain local occupant as a separate local creation (a fresh item with
    /// its own payload), never as the create target's content. The fresh
    /// Create commits as the interrupted action's replacement, so the requeued
    /// intent path adopts it instead of minting a second identity.
    #[tokio::test]
    async fn startup_scan_of_requeued_first_attach_create_mints_a_new_item() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        // The remote create target's registry row, as persist_target_records
        // records it before any effect.
        let target = ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: target,
                parent_id: Some(fixture.root_item),
                name: "collide.txt".to_owned(),
                name_key: "collide.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: OperationId::new(),
                content_version_id: Some(VersionId::new()),
                deleted: false,
                metadata_json: serde_json::json!({ "size": 4 }),
            })
            .await
            .unwrap();
        let action_id = hfdrive_core::ids::ActionId::new();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(target),
                kind: hfdrive_state::LocalActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: None,
                new_version: Some(VersionId::new()),
                source_path: None,
                target_path: Some(PathBuf::from("collide.txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();
        // The crash: the placeholder never landed and the user's own plain
        // file occupies the create target.
        std::fs::write(fixture.root.join("collide.txt"), b"plain local bytes").unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        // Startup recovery refuses the occupied creation and requeues it.
        assert_eq!(runtime.recover_actions().await.unwrap(), 1);
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Requeued
        );
        // Windows case variants resolve to the same contested create target.
        let case_state = hfdrive_windows::filesystem::volume::query_file_state(
            &fixture.root.join("COLLIDE.TXT"),
        )
        .unwrap();
        assert!(matches!(
            crate::sync::observe::create_target_occupant(
                &fixture.account,
                fixture.connection,
                fixture.root_item,
                Path::new("COLLIDE.TXT"),
                &case_state,
            )
            .await,
            Some(crate::sync::observe::CreateTargetOccupant::FreshCreation {
                action_id: id,
            }) if id == action_id
        ));
        // Startup discovery resolves the occupant against the requeued
        // create target.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let entries = fixture
            .account
            .list_outbox(fixture.connection, None, 100)
            .await
            .unwrap();
        assert_eq!(
            entries.len(),
            1,
            "the occupant gets one fresh Create and no content edit"
        );
        let entry = entries[0].clone();
        let created = match parse_intent(&entry).unwrap() {
            SyncIntent::Create {
                item_id,
                kind,
                content,
                ..
            } => {
                assert_eq!(kind, IntentKind::File);
                assert!(content.is_some(), "a file creation carries its payload");
                ItemId::from_uuid(item_id).unwrap()
            }
            intent => panic!("the occupant must receive a fresh Create, got {intent:?}"),
        };
        assert_ne!(
            created, target,
            "the occupant is never the create target's item"
        );
        assert_eq!(
            entry.operation_id,
            OperationId::from_uuid(*action_id.as_uuid()).unwrap(),
            "the fresh Create is the interrupted action's replacement"
        );
        let item = fixture
            .account
            .item(fixture.connection, created)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(item.parent_id, Some(fixture.root_item));
        assert_eq!(item.name, "collide.txt");
        assert_eq!(item.kind, hfdrive_state::ItemKind::File);
        // The requeued intent path adopts the recorded replacement: it mints
        // no second identity and never rewrites the entry.
        assert_eq!(
            crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                .await
                .unwrap(),
            crate::sync::publish::LocalActionOutcome {
                applied: 0,
                requeued: 1,
            },
        );
        let entries = fixture
            .account
            .list_outbox(fixture.connection, None, 100)
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].operation_id, entry.operation_id);
        assert_eq!(entries[0].intent_json, entry.intent_json);
        assert_eq!(
            std::fs::read(fixture.root.join("collide.txt")).unwrap(),
            b"plain local bytes"
        );
        // An unchanged scan of the pending replacement is clean evidence,
        // not another content generation or upload.
        let unchanged = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            Path::new("collide.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            unchanged,
            crate::sync::observe::Classification::Ignored
        ));
        assert_eq!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .len(),
            1
        );
        // Once that replacement completes, its historical action must not
        // capture a later occupant as the replacement item's content.
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: String::new(),
            },
            hfdrive_state::OutboxTransition::Published,
            hfdrive_state::OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, entry.operation_id, transition)
                .await
                .unwrap();
        }
        crate::sync::apply::complete_publication(
            &fixture.account,
            fixture.connection,
            entry.operation_id,
        )
        .await
        .unwrap();
        let unchanged_completed = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            Path::new("collide.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            unchanged_completed,
            crate::sync::observe::Classification::Ignored
        ));
        std::fs::write(fixture.root.join("collide.txt"), b"later local bytes").unwrap();
        let same_object_edit = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            Path::new("collide.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            same_object_edit,
            crate::sync::observe::Classification::ContentChanged { item_id, .. }
                if item_id == created
        ));
        let mut renamed = item.clone();
        renamed.name = "collide-renamed.txt".to_owned();
        renamed.name_key = String::from_utf8(hfdrive_core::names::collision_key(&renamed.name))
            .expect("collision keys are UTF-8");
        fixture.account.upsert_item(renamed).await.unwrap();
        std::fs::remove_file(fixture.root.join("collide.txt")).unwrap();
        std::fs::write(fixture.root.join("collide.txt"), b"replacement occupant").unwrap();
        let later = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            Path::new("collide.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        let (new_item, new_state) = match later {
            crate::sync::observe::Classification::Created {
                item_id,
                is_directory,
                state,
                replaces: None,
            } => {
                assert_ne!(item_id, created);
                (item_id, (is_directory, state))
            }
            other => panic!("a replaced occupant must be a fresh creation, got {other:?}"),
        };
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        runtime
            .persist_change(
                new_item,
                Path::new("collide.txt"),
                Some(new_state.0),
                &new_state.1,
                true,
                None,
            )
            .await
            .unwrap();
        let entries_before = fixture
            .account
            .list_outbox(fixture.connection, None, 100)
            .await
            .unwrap()
            .len();
        let unchanged_after_create = crate::sync::observe::classify_observation(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            &crate::sync::observe::EchoTable::default(),
            Path::new("collide.txt"),
            hfdrive_windows::filesystem::WatchAction::Modified,
            0,
        )
        .await;
        assert!(matches!(
            unchanged_after_create,
            crate::sync::observe::Classification::Ignored
        ));
        assert_eq!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .len(),
            entries_before,
            "an unchanged post-replacement scan must not duplicate the creation"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn idle_reconciliation_waits_for_invalidations_and_preserves_directory_work() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        let remote = HeadOnlyRemote::default();
        let reads = remote.head_reads.clone();
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;
        runtime.drive().await;
        assert_eq!(
            reads.load(Ordering::Relaxed),
            1,
            "an idle tick must not reread remote HEAD"
        );

        fixture
            .account
            .record_head_invalidation(fixture.connection, Some("change".to_owned()))
            .await
            .unwrap();
        runtime.drive().await;
        runtime.drive().await;
        assert_eq!(
            reads.load(Ordering::Relaxed),
            2,
            "a persisted invalidation must wake an idle connection once"
        );

        runtime.pause();
        fixture
            .account
            .record_head_invalidation(fixture.connection, Some("while-paused".to_owned()))
            .await
            .unwrap();
        runtime.drive().await;
        assert_eq!(reads.load(Ordering::Relaxed), 2);
        assert!(
            fixture
                .account
                .scan_state(fixture.connection)
                .await
                .unwrap()
                .unwrap()
                .pending_head_refresh
        );
        runtime.resume();
        runtime.drive().await;
        runtime.drive().await;
        assert_eq!(reads.load(Ordering::Relaxed), 3);

        let item_id = ItemId::new();
        let intent = SyncIntent::Create {
            item_id: *item_id.as_uuid(),
            parent_id: *fixture.root_item.as_uuid(),
            name: "folder".to_owned(),
            kind: IntentKind::Directory,
            content: None,
        };
        let entry = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(item_id),
            None,
            None,
            0,
            &intent,
        )
        .unwrap();
        let operation = entry.operation_id;
        fixture
            .account
            .record_observed_work(
                Some(hfdrive_state::ItemRecord {
                    connection_id: fixture.connection,
                    item_id,
                    parent_id: Some(fixture.root_item),
                    name: "folder".to_owned(),
                    name_key: "folder".to_owned(),
                    kind: hfdrive_state::ItemKind::Directory,
                    revision: operation,
                    content_version_id: None,
                    deleted: false,
                    metadata_json: serde_json::json!({}),
                }),
                entry,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            fixture
                .account
                .work_counts(fixture.connection)
                .await
                .unwrap()
                .pending_files,
            0
        );
        runtime.drive().await;
        assert_eq!(
            reads.load(Ordering::Relaxed),
            4,
            "directory-only work cannot depend on pending file counts"
        );
        assert_ne!(
            fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    fn pump_outcome() -> PumpOutcome {
        PumpOutcome {
            disconnect: Ok(()),
            worker_panicked: false,
            retry: None,
        }
    }

    /// Runtime liveness is classified from live evidence on every call, never
    /// from a stale snapshot: missing, cancelled, finished (own scope stopped
    /// or task ended) and active are all distinguishable, and local data is
    /// preserved in every state.
    #[tokio::test]
    async fn pump_liveness_reports_missing_cancelled_finished_and_active() {
        let connection = CancellationToken::new();

        // Missing: no CFAPI pump is attached.
        let missing = pump_liveness(&connection, None);
        assert_eq!(missing, RuntimeState::Missing);
        assert!(!missing.is_active());

        // Active: the pump's scope is live and its task has not ended.
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let pump_token = connection.child_token();
        let task = tokio::spawn(async move {
            let _ = hold_rx.await;
            pump_outcome()
        });
        let handle = PumpHandle {
            token: pump_token.clone(),
            task,
            connected_root: false,
        };
        assert_eq!(
            pump_liveness(&connection, Some(&handle)),
            RuntimeState::Active
        );

        // Finished: the pump's own scope stopped (its work is draining) even
        // though its task has not ended yet.
        pump_token.cancel();
        assert_eq!(
            pump_liveness(&connection, Some(&handle)),
            RuntimeState::Finished
        );
        drop(hold_tx);

        // Finished: the pump task ran to its end while its scope stayed live.
        let task = tokio::spawn(async { pump_outcome() });
        let handle = PumpHandle {
            token: connection.child_token(),
            task,
            connected_root: false,
        };
        while !handle.task.is_finished() {
            tokio::task::yield_now().await;
        }
        assert!(!handle.token.is_cancelled());
        assert_eq!(
            pump_liveness(&connection, Some(&handle)),
            RuntimeState::Finished
        );

        // Cancelled: the connection scope fired first, regardless of the pump.
        let task = tokio::spawn(async { pump_outcome() });
        let handle = PumpHandle {
            token: connection.child_token(),
            task,
            connected_root: false,
        };
        connection.cancel();
        assert_eq!(
            pump_liveness(&connection, Some(&handle)),
            RuntimeState::Cancelled
        );
        assert!(!pump_liveness(&connection, Some(&handle)).is_active());
    }

    #[tokio::test]
    async fn active_pump_without_observer_supplies_primary_work_error() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        runtime.attach_pump_for_test().await;

        let health = runtime.health().await;
        assert_eq!(health.runtime, RuntimeState::Active);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some("Local file observation is unavailable; reconnect the drive")
        );

        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn observer_absence_preserves_an_existing_primary_work_error() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        runtime.attach_pump_for_test().await;
        runtime.local_failure("the capture round failed and was recorded");

        let health = runtime.health().await;
        assert_eq!(health.runtime, RuntimeState::Active);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some("the capture round failed and was recorded")
        );

        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// The remote of the incomplete-inventory regression: the catalog side
    /// serves exactly the root-only committed catalog, the ordinary listing's
    /// first page carries only managed control objects and every follow-up
    /// page fails like a transport error until the test lets the walk finish.
    /// Every other remote effect is refused, so any write in this scenario
    /// fails the test instead of pretending success.
    struct PartialInventoryRemote {
        head: Option<crate::sync::remote::RemoteHead>,
        records: Vec<(hfdrive_publication::MetadataRecord, bytes::Bytes)>,
        listing_down: AtomicBool,
        /// The very first listing page fails like a transport error: the
        /// walk observes no inventory page at all and the round fails.
        fail_first_page: AtomicBool,
        /// One complete listing page carrying a single ordinary file that no
        /// committed catalog names: full inventory coverage with known drift.
        drift_walk: AtomicBool,
        fail_second_head: bool,
        head_reads: std::sync::atomic::AtomicUsize,
    }

    impl PartialInventoryRemote {
        async fn catalog(
            workspace: WorkspaceId,
            commit: hfdrive_core::ids::CommitId,
            items: &[hfdrive_core::format::ItemRecord],
        ) -> Self {
            let (records, _catalog_root, head) =
                crate::sync::test_support::committed_catalog(workspace, commit, items).await;
            Self {
                head: Some(head),
                records,
                listing_down: AtomicBool::new(true),
                fail_first_page: AtomicBool::new(false),
                drift_walk: AtomicBool::new(false),
                fail_second_head: false,
                head_reads: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        /// Lets the listing's follow-up pages answer again: the next round's
        /// walk covers the whole tree.
        fn finish_walk(&self) {
            self.listing_down.store(false, Ordering::SeqCst);
        }
    }

    impl crate::sync::remote::RemoteOps for PartialInventoryRemote {
        type Reader = crate::sync::test_support::UnusedReader;
        type Events = crate::sync::test_support::UnusedEvents;
        type OrdinaryReader = crate::sync::test_support::UnusedOrdinaryRead;

        fn event_source(&self) -> Result<Self::Events, crate::sync::remote::RemoteError> {
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn read_head(
            &self,
            _: &CancellationToken,
        ) -> Result<Option<crate::sync::remote::RemoteHead>, crate::sync::remote::RemoteError>
        {
            let read = self.head_reads.fetch_add(1, Ordering::Relaxed);
            if self.fail_second_head && read == 1 {
                return Err(crate::sync::remote::RemoteError::Transport);
            }
            Ok(self.head.clone())
        }

        async fn read_metadata(
            &self,
            record: hfdrive_publication::MetadataRecord,
            _: &CancellationToken,
        ) -> Result<bytes::Bytes, crate::sync::remote::RemoteError> {
            self.records
                .iter()
                .find(|(key, _)| *key == record)
                .map(|(_, body)| body.clone())
                .ok_or(crate::sync::remote::RemoteError::RemoteContentUnavailable)
        }

        async fn list_ordinary(
            &self,
            cursor: Option<crate::sync::ordinary_remote::OrdinaryCursor>,
            _: &CancellationToken,
        ) -> Result<crate::sync::ordinary_remote::OrdinaryListing, crate::sync::remote::RemoteError>
        {
            use crate::sync::ordinary_remote::{OrdinaryCursor, OrdinaryEntry, OrdinaryListing};
            if cursor.is_none() {
                if self.fail_first_page.load(Ordering::SeqCst) {
                    // The very first listing page fails like a transport
                    // error: no inventory page is ever observed.
                    return Err(crate::sync::remote::RemoteError::Transport);
                }
                if self.drift_walk.load(Ordering::SeqCst) {
                    // One complete page carrying one ordinary file no
                    // committed catalog names: full inventory coverage with
                    // known, unabsorbed drift.
                    return Ok(OrdinaryListing {
                        entries: vec![OrdinaryEntry {
                            key: "photos/cat.jpg".to_owned(),
                            size: 7,
                            is_file: true,
                            modified: None,
                            content_id: None,
                        }],
                        next: None,
                    });
                }
                // Page one: only managed control objects, which never join
                // the ordinary tree.
                return Ok(OrdinaryListing {
                    entries: vec![
                        OrdinaryEntry {
                            key: ".hfdrive/HEAD".to_owned(),
                            size: 7,
                            is_file: true,
                            modified: None,
                            content_id: None,
                        },
                        OrdinaryEntry {
                            key: ".hfdrive/sync/entries/0000.json".to_owned(),
                            size: 2,
                            is_file: true,
                            modified: None,
                            content_id: None,
                        },
                    ],
                    next: Some(OrdinaryCursor::new("page:2".to_owned())),
                });
            }
            if self.listing_down.load(Ordering::SeqCst) {
                // The page after the control-only first page fails like a
                // transport error: the walk keeps page one and can never
                // prove the rest of the tree.
                return Err(crate::sync::remote::RemoteError::Transport);
            }
            Ok(OrdinaryListing {
                entries: Vec::new(),
                next: None,
            })
        }

        async fn initialize(
            &self,
            _: hfdrive_publication::coordinator::PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<hfdrive_publication::coordinator::InitOutcome, crate::sync::remote::RemoteError>
        {
            panic!("unexpected initialization in the partial-inventory scenario")
        }

        async fn publish(
            &self,
            _: &crate::sync::remote::RemoteHead,
            _: hfdrive_publication::coordinator::PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<hfdrive_publication::coordinator::PublishResult, crate::sync::remote::RemoteError>
        {
            panic!("unexpected publication in the partial-inventory scenario")
        }

        async fn resolve_uncertain(
            &self,
            _: &hfdrive_publication::coordinator::PublicationCandidate,
            _: Option<hfdrive_publication::ancestry::AncestryCursor>,
            _: &CancellationToken,
        ) -> Result<
            hfdrive_publication::coordinator::UncertainResolution,
            crate::sync::remote::RemoteError,
        > {
            panic!("unexpected uncertain resolution in the partial-inventory scenario")
        }

        async fn find_committed_operation(
            &self,
            _: hfdrive_core::ids::CommitId,
            _: hfdrive_core::ids::OperationId,
            _: &CancellationToken,
        ) -> Result<Option<hfdrive_core::ids::CommitId>, crate::sync::remote::RemoteError> {
            panic!("unexpected operation search in the partial-inventory scenario")
        }

        async fn ingest_payload(
            &self,
            _: &hfdrive_core::storage::StableSnapshot,
            _: &CancellationToken,
        ) -> Result<hfdrive_hf::IngestionCheckpoint, crate::sync::remote::RemoteError> {
            panic!("unexpected ingestion in the partial-inventory scenario")
        }

        async fn commit_payload_cas(
            &self,
            _: &hfdrive_core::storage::StableSnapshot,
            _: &hfdrive_hf::IngestionCheckpoint,
            _: &CancellationToken,
        ) -> Result<hfdrive_hf::CasCommitCheckpoint, crate::sync::remote::RemoteError> {
            panic!("unexpected CAS commit in the partial-inventory scenario")
        }

        async fn bind_payload(
            &self,
            _: &hfdrive_core::storage::StableSnapshot,
            _: &hfdrive_hf::CasCommitCheckpoint,
            _: &CancellationToken,
        ) -> Result<hfdrive_core::storage::ObjectRef, crate::sync::remote::RemoteError> {
            panic!("unexpected payload binding in the partial-inventory scenario")
        }

        async fn open_range(
            &self,
            _: &hfdrive_core::storage::ObjectRef,
            _: hfdrive_core::storage::ByteRange,
            _: &hfdrive_hf::RangeCache,
            _: &CancellationToken,
        ) -> Result<Self::Reader, crate::sync::remote::RemoteError> {
            panic!("unexpected range open in the partial-inventory scenario")
        }

        async fn probe_read(
            &self,
            _: &CancellationToken,
        ) -> Result<(), crate::sync::remote::RemoteError> {
            panic!("unexpected read probe in the partial-inventory scenario")
        }

        async fn probe_write(
            &self,
            _: &CancellationToken,
        ) -> Result<(), crate::sync::remote::RemoteError> {
            panic!("unexpected write probe in the partial-inventory scenario")
        }

        async fn observe_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<
            Option<crate::sync::ordinary_remote::OrdinaryObject>,
            crate::sync::remote::RemoteError,
        > {
            panic!("unexpected ordinary observation in the partial-inventory scenario")
        }

        async fn open_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Self::OrdinaryReader, crate::sync::remote::RemoteError> {
            panic!("unexpected ordinary read in the partial-inventory scenario")
        }

        async fn write_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: crate::sync::ordinary_remote::OrdinaryGuard,
            _: &hfdrive_core::storage::StableSnapshot,
            _: &CancellationToken,
        ) -> Result<
            crate::sync::ordinary_remote::OrdinaryWriteOutcome,
            crate::sync::remote::RemoteError,
        > {
            panic!("unexpected ordinary write in the partial-inventory scenario")
        }

        async fn read_sync_record(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<
            Option<crate::sync::ordinary_remote::SyncRecord>,
            crate::sync::remote::RemoteError,
        > {
            // This fixture holds no shared agreement records: an absent
            // record is the honest read answer. Every write stays refused.
            Ok(None)
        }

        async fn write_sync_record(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: crate::sync::ordinary_remote::OrdinaryGuard,
            _: bytes::Bytes,
            _: &CancellationToken,
        ) -> Result<
            crate::sync::ordinary_remote::OrdinaryWriteOutcome,
            crate::sync::remote::RemoteError,
        > {
            panic!("unexpected sync-record write in the partial-inventory scenario")
        }
    }

    /// A second-page listing failure returns partial inventory: the first
    /// page carried only managed control objects, so no candidate stepped and
    /// no drift was counted, yet the pages the listing never returned are
    /// unknown. Zero known drift must never project `UpToDate` — the health
    /// keeps a work error (the input that keeps the status projection off
    /// `UpToDate`) until a complete ordinary pass succeeds.
    #[tokio::test]
    async fn control_only_first_page_with_a_listing_failure_never_projects_up_to_date() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let applied = hfdrive_core::ids::CommitId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = std::slice::from_ref(&root);
        plan::record_common_bases(&fixture.account, fixture.connection, applied, records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        let remote = PartialInventoryRemote::catalog(fixture.workspace, applied, records).await;
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;

        // The catalog held only the root and the listing's first page held
        // only control objects: zero known drift over an inventory whose
        // remaining pages were never returned.
        let health = runtime.health().await;
        assert_eq!(
            health.pending_files + health.dirty_files + health.conflict_files,
            0
        );
        assert!(
            health.ordinary_incomplete,
            "the projection carries the incomplete inventory"
        );
        assert!(!health.ordinary_current);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some(
                "the ordinary inventory walk is incomplete: pages the listing never returned may hold unknown changes and the walk retries"
            ),
        );

        // A completed local scan proves nothing about the remote tree and
        // never lifts the incompleteness.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let health = runtime.health().await;
        assert!(!health.ordinary_current);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some(
                "the ordinary inventory walk is incomplete: pages the listing never returned may hold unknown changes and the walk retries"
            ),
        );

        // The walk completes: only then may the projection clear.
        runtime.remote().finish_walk();
        runtime.drive().await;
        let health = runtime.health().await;
        assert!(!health.ordinary_incomplete);
        assert!(health.ordinary_current);
        assert!(health.last_error.is_none());

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// The first-page twin of the partial-inventory regression: the listing's
    /// very first page fails like a transport error, so the round fails
    /// before any ordinary inventory is observed and `ordinary_incomplete`
    /// never even saw the walk. A completed local scan still proves nothing
    /// about the remote tree and must keep the round's work error (the input
    /// that keeps the status projection off `UpToDate`) instead of clearing
    /// it back toward `UpToDate`.
    #[tokio::test]
    async fn first_page_listing_failure_then_local_scan_never_projects_up_to_date() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let applied = hfdrive_core::ids::CommitId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = std::slice::from_ref(&root);
        plan::record_common_bases(&fixture.account, fixture.connection, applied, records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        let remote = PartialInventoryRemote::catalog(fixture.workspace, applied, records).await;
        remote.fail_first_page.store(true, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;

        // The round failed before observing any ordinary inventory: no
        // current evidence exists and the round's error stands.
        let health = runtime.health().await;
        assert!(!health.ordinary_incomplete);
        assert!(!health.ordinary_current);
        let round_error = health
            .last_error
            .clone()
            .expect("the failed round is named");
        assert!(
            round_error.is_failure(),
            "a failed round is recorded as a failure, never as pending evidence"
        );

        // A completed local scan must preserve the round's error: it never
        // clears a standing error without current ordinary evidence.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let health = runtime.health().await;
        assert!(!health.ordinary_current);
        assert_eq!(health.last_error.as_ref(), Some(&round_error));

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// A complete ordinary inventory with known drift: the walk covers the
    /// whole tree in one page, yet one listed ordinary file is neither
    /// absorbed nor settled on this read-only connection and stays pending.
    /// The complete walk must not let a local scan clear the drift error back
    /// toward `UpToDate`; only a later complete zero-drift inventory is
    /// current evidence again and clears the ordinary error as before.
    #[tokio::test]
    async fn complete_inventory_with_known_ordinary_drift_never_projects_up_to_date() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let applied = hfdrive_core::ids::CommitId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = std::slice::from_ref(&root);
        plan::record_common_bases(&fixture.account, fixture.connection, applied, records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        let remote = PartialInventoryRemote::catalog(fixture.workspace, applied, records).await;
        remote.drift_walk.store(true, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::ReadOnly,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;

        // Full inventory coverage with one unabsorbed ordinary change: the
        // walk is complete — and still not current evidence.
        let health = runtime.health().await;
        assert!(!health.ordinary_incomplete);
        assert!(!health.ordinary_current);
        let drift_error =
            "ordinary synchronization has 1 unresolved change(s) and 0 exact-path issue(s) pending";
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some(drift_error)
        );

        // A completed local scan must keep the drift pending instead of
        // clearing the error that holds the projection off `UpToDate`.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let health = runtime.health().await;
        assert!(!health.ordinary_current);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some(drift_error)
        );

        // The ordinary file leaves the bucket: the next complete zero-drift
        // inventory is current evidence again and clears the ordinary error
        // as before.
        runtime.remote().drift_walk.store(false, Ordering::SeqCst);
        runtime.remote().finish_walk();
        runtime.drive().await;
        let health = runtime.health().await;
        assert!(health.ordinary_current);
        assert!(health.last_error.is_none());

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// Startup, before the first local discovery: the health names local
    /// discovery exactly — the startup sentinel in its own recovery class,
    /// cleared by the first successful scan — and claims nothing about the
    /// remote inventory.
    #[tokio::test]
    async fn startup_health_names_local_discovery_before_the_first_scan() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);

        let health = runtime.health().await;
        assert_eq!(
            health.last_error,
            Some(HealthError::LocalDiscovery(
                ConnectionRuntime::<crate::sync::test_support::HeadOnlyRemote>::LOCAL_DISCOVERY_STARTING
                    .to_owned()
            )),
            "the startup projection is the local discovery sentinel, never a remote claim"
        );
        assert!(!health.ordinary_current);
        assert!(!health.ordinary_incomplete);

        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// First successful discovery before any remote listing has run: the
    /// unstarted inventory is represented distinctly from a failed one. The
    /// health carries the unstarted-inventory entry — the pending evidence the
    /// status layer projects with the unknown-evidence convention — and never
    /// the incomplete-walk message that claims a listing stopped early.
    #[tokio::test]
    async fn first_discovery_before_any_listing_projects_unstarted_not_failure() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, cancel) = unlink_runtime(&fixture);
        assert_eq!(
            runtime.health().await.last_error,
            Some(HealthError::LocalDiscovery(
                ConnectionRuntime::<crate::sync::test_support::HeadOnlyRemote>::LOCAL_DISCOVERY_STARTING
                    .to_owned()
            )),
        );

        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let health = runtime.health().await;
        assert_eq!(health.last_error, Some(HealthError::InventoryUnstarted));
        assert!(
            health
                .last_error
                .as_ref()
                .is_some_and(|error| !error.is_failure()),
            "an unstarted inventory is unknown evidence, never a recorded failure"
        );
        assert_ne!(
            health.last_error.as_ref().map(HealthError::message),
            Some(
                ConnectionRuntime::<crate::sync::test_support::HeadOnlyRemote>::ORDINARY_INVENTORY_INCOMPLETE
            ),
            "no listing ran, so no incomplete walk is ever projected"
        );
        assert!(!health.ordinary_incomplete);
        assert!(!health.ordinary_current);

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// A transient local scan failure is cleared by the next successful local
    /// discovery while the drive stays quiet: the standing current ordinary
    /// evidence is untouched and no publication round runs in between. Only
    /// the scan's own failure class ever clears this way.
    #[tokio::test]
    async fn successful_rescan_clears_only_its_own_failure_on_a_quiet_drive() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let applied = hfdrive_core::ids::CommitId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = std::slice::from_ref(&root);
        plan::record_common_bases(&fixture.account, fixture.connection, applied, records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        let remote = PartialInventoryRemote::catalog(fixture.workspace, applied, records).await;
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        // One complete walk over a clean tree: current ordinary evidence. The
        // startup sentinel is local discovery's own entry and stands — as
        // recorded — until a successful scan clears it.
        runtime.remote().finish_walk();
        runtime.drive().await;
        let health = runtime.health().await;
        assert!(health.ordinary_current);
        assert_eq!(
            health.last_error,
            Some(HealthError::LocalDiscovery(
                ConnectionRuntime::<PartialInventoryRemote>::LOCAL_DISCOVERY_STARTING.to_owned()
            )),
        );

        // A transient local discovery failure lands in its own class,
        // replacing the recovered sentinel of the same class.
        runtime.local_failure("a transient local discovery failure");
        let health = runtime.health().await;
        assert_eq!(
            health.last_error,
            Some(HealthError::LocalDiscovery(
                "a transient local discovery failure".to_owned()
            ))
        );

        // The next successful discovery clears exactly that failure — with no
        // publication round between the recovery and the clean projection.
        runtime.start_observer().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !runtime.local_ready.load(Ordering::Acquire) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let health = runtime.health().await;
        assert!(
            health.last_error.is_none(),
            "the recovered local failure is gone without another publication round: {:?}",
            health.last_error
        );
        assert!(
            health.ordinary_current,
            "the quiet drive keeps its standing current ordinary evidence"
        );

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn failed_second_head_does_not_complete_last_recovered_move() {
        use crate::sync::plan;
        use crate::sync::publish::CandidateBundle;
        use crate::sync::test_support::{committed_catalog, connection_fixture};
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let initial = hfdrive_core::ids::CommitId::new();
        let candidate = hfdrive_core::ids::CommitId::new();
        let revision = OperationId::new();
        let operation = OperationId::new();
        let version = VersionId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let file = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(fixture.root_item),
            name: "old.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: revision,
            content_version_id: Some(version),
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        plan::record_common_bases(
            &fixture.account,
            fixture.connection,
            initial,
            &[root.clone(), file.clone()],
        )
        .await
        .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(initial),
            )
            .await
            .unwrap();
        let moved = ItemRecord {
            name: "moved.txt".to_owned(),
            item_revision: operation,
            location_operation: operation,
            ..file.clone()
        };
        let (mut records, _catalog, head) =
            committed_catalog(fixture.workspace, candidate, &[root.clone(), moved]).await;
        let mut commit = None;
        for (record, body) in &mut records {
            if *record == hfdrive_publication::MetadataRecord::Commit(candidate) {
                let mut body_commit = hfdrive_core::format::from_commit_bytes(body).unwrap();
                body_commit.parent_commit_id = Some(initial);
                body_commit.operation_ids = vec![operation];
                *body = hfdrive_core::format::to_commit_bytes(&body_commit)
                    .unwrap()
                    .into();
                commit = Some(body_commit);
            }
        }
        let bundle = CandidateBundle {
            head: serde_json::to_value(&head.head).unwrap(),
            commit: serde_json::to_value(commit.unwrap()).unwrap(),
            versions: Vec::new(),
        };
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(file.item_id),
            Some(initial),
            None,
            1,
            &SyncIntent::Move {
                item_id: *file.item_id.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "moved.txt".to_owned(),
            },
        )
        .unwrap();
        fixture.account.record_outbox(entry).await.unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: candidate,
                candidate_head_json: serde_json::to_value(bundle).unwrap(),
                expected_etag: "\"candidate\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::PublishUnknown {
                retry_class: hfdrive_state::RetryClass::None,
                next_attempt_at_ms: None,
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
        let mut remote =
            PartialInventoryRemote::catalog(fixture.workspace, candidate, &[root]).await;
        // Replace the constructor's catalog with the exact candidate evidence;
        // only its two HEAD reads matter in this recovery window.
        remote.head = Some(head);
        remote.records = records;
        remote.fail_second_head = true;
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;

        assert_eq!(runtime.remote().head_reads.load(Ordering::Relaxed), 2);
        let pending = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.state, OutboxState::LocalApplyPending);
        assert_eq!(pending.candidate_commit, Some(candidate));
        assert!(pending.candidate_head_json.is_some());
        assert_eq!(
            fixture
                .account
                .baseline(fixture.connection)
                .await
                .unwrap()
                .applied_commit,
            Some(initial)
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn skipped_round_preserves_incomplete_inventory_and_refresh_retry() {
        use crate::sync::plan;
        use crate::sync::test_support::connection_fixture;
        use hfdrive_core::format::{ItemKind, ItemRecord};
        let fixture = connection_fixture().await;
        let revision = OperationId::new();
        let applied = hfdrive_core::ids::CommitId::new();
        let root = ItemRecord {
            item_id: fixture.root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        };
        let records = std::slice::from_ref(&root);
        plan::record_common_bases(&fixture.account, fixture.connection, applied, records)
            .await
            .unwrap();
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(applied),
            )
            .await
            .unwrap();
        let remote = PartialInventoryRemote::catalog(fixture.workspace, applied, records).await;
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.drive().await;
        assert!(runtime.health().await.ordinary_incomplete);

        // An unbound replacement forces run_round to return before its HEAD
        // read. Its retry timer keeps upload_pass from binding it first.
        let item = local_item(&fixture, "blocked.txt").await;
        std::fs::write(fixture.root.join("blocked.txt"), b"blocked").unwrap();
        let action_id = hfdrive_core::ids::ActionId::new();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(item),
                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                expected_file_id: None,
                expected_generation: Some(0),
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: Some("blocked.txt".into()),
                target_path: Some("blocked.txt".into()),
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        let ctx = runtime.round_context(&cancel);
        assert_eq!(
            crate::sync::publish::execute_pending_actions(&ctx)
                .await
                .unwrap()
                .requeued,
            1
        );
        let replacement = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::PublishUnknown {
                retry_class: hfdrive_state::RetryClass::Backoff,
                next_attempt_at_ms: Some(now_ms() + 60_000),
            },
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, replacement, transition)
                .await
                .unwrap();
        }
        let invalidated = fixture
            .account
            .record_head_invalidation(fixture.connection, Some("skipped".to_owned()))
            .await
            .unwrap();
        assert!(invalidated.pending_head_refresh);
        runtime.drive().await;
        let health = runtime.health().await;
        assert!(health.ordinary_incomplete);
        assert_eq!(
            health.last_error.as_ref().map(HealthError::message),
            Some(ConnectionRuntime::<PartialInventoryRemote>::ORDINARY_INVENTORY_INCOMPLETE)
        );
        assert!(runtime.reconcile_requested.load(Ordering::Acquire));
        assert!(
            fixture
                .account
                .scan_state(fixture.connection)
                .await
                .unwrap()
                .unwrap()
                .pending_head_refresh,
            "a round without HEAD/inventory observation cannot acknowledge the refresh"
        );

        // Remove only this artificial blocker, then prove that the retained
        // retry reaches a complete walk and clears both warning and refresh.
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();
        let raw = rusqlite::Connection::open(database).unwrap();
        raw.execute_batch("DELETE FROM local_actions; DELETE FROM outbox;")
            .unwrap();
        drop(raw);
        runtime.remote().finish_walk();
        runtime.drive().await;
        let health = runtime.health().await;
        assert!(!health.ordinary_incomplete);
        assert!(health.ordinary_current);
        assert!(health.last_error.is_none());
        assert!(
            !fixture
                .account
                .scan_state(fixture.connection)
                .await
                .unwrap()
                .unwrap()
                .pending_head_refresh
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    // ---- unlink safety regressions ---------------------------

    /// Builds one runtime over the real fixture, paused so no remote work runs.
    fn unlink_runtime(
        fixture: &crate::sync::test_support::TestConnection,
    ) -> (
        Arc<ConnectionRuntime<crate::sync::test_support::HeadOnlyRemote>>,
        CancellationToken,
    ) {
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            crate::sync::test_support::HeadOnlyRemote::default(),
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        (runtime, cancel)
    }

    /// Registers one registry item with a real local file at `path`.
    async fn local_item(fixture: &crate::sync::test_support::TestConnection, path: &str) -> ItemId {
        let item_id = ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id,
                parent_id: Some(fixture.root_item),
                name: path.to_owned(),
                name_key: path.to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: OperationId::new(),
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        item_id
    }

    /// The reviewed plan identity of one live file: exact NTFS identity, size
    /// and modification time as `prepare_unlink` would record them.
    fn unlink_entry(root: &Path, item_id: ItemId, path: &str) -> crate::sync::engine::UnlinkFile {
        let live = query_file_state(&root.join(path)).unwrap();
        crate::sync::engine::UnlinkFile {
            item_id,
            path: PathBuf::from(path),
            version_id: Some(VersionId::new()),
            volume_serial_number: live.identity.volume_serial_number,
            file_id: live.identity.file_id,
            size: live.size,
            last_write_time_100ns: live.last_write_time_100ns,
            partial: false,
        }
    }

    fn abandon_plan(
        connection: ConnectionId,
        entry: crate::sync::engine::UnlinkFile,
    ) -> crate::sync::engine::UnlinkPlan {
        crate::sync::engine::UnlinkPlan {
            connection_id: connection,
            mode: crate::sync::engine::UnlinkMode::RemoveUnavailable,
            abandon: vec![entry],
            ..Default::default()
        }
    }

    /// The guarded abandonment re-checks cleanliness **at execution time**:
    /// an entry that is dirty or carries an unresolved conflict is preserved
    /// untouched and blocks the removal, and a plan with any partial file is
    /// refused before a single deletion.
    #[tokio::test]
    async fn abandon_unavailable_never_deletes_dirty_or_conflicted_entries() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(
            fixture.root.join("dirty.txt"),
            b"unsynchronized local bytes",
        )
        .unwrap();
        std::fs::write(
            fixture.root.join("conflicted.txt"),
            b"competing local bytes",
        )
        .unwrap();
        let dirty_item = local_item(&fixture, "dirty.txt").await;
        let conflicted_item = local_item(&fixture, "conflicted.txt").await;
        let (runtime, cancel) = unlink_runtime(&fixture);

        // Dirty evidence: the entry can never be abandoned.
        fixture
            .account
            .bump_observation(fixture.connection, dirty_item, None)
            .await
            .unwrap();
        let error = runtime
            .abandon_unavailable(
                &fixture.root,
                &abandon_plan(
                    fixture.connection,
                    unlink_entry(&fixture.root, dirty_item, "dirty.txt"),
                ),
                true,
            )
            .await
            .unwrap_err();
        assert!(
            error.reason.contains("no longer clean and zero-residency"),
            "a dirty entry is refused at the deletion boundary: {error:?}"
        );
        assert_eq!(error.files, vec!["dirty.txt".to_owned()]);
        assert_eq!(
            std::fs::read(fixture.root.join("dirty.txt")).unwrap(),
            b"unsynchronized local bytes",
            "the dirty entry is preserved untouched"
        );

        // Unresolved conflict evidence: the entry can never be abandoned.
        fixture
            .account
            .record_conflict(hfdrive_state::ConflictRecord {
                connection_id: fixture.connection,
                conflict_id: hfdrive_core::ids::ConflictId::new(),
                item_id: conflicted_item,
                competing_ops: vec![OperationId::new(), OperationId::new()],
                revisions_json: serde_json::json!({}),
                original_names: vec!["conflicted.txt".to_owned()],
                resolution_state: hfdrive_state::ConflictResolution::Unresolved,
                detected_at_ms: None,
            })
            .await
            .unwrap();
        let error = runtime
            .abandon_unavailable(
                &fixture.root,
                &abandon_plan(
                    fixture.connection,
                    unlink_entry(&fixture.root, conflicted_item, "conflicted.txt"),
                ),
                true,
            )
            .await
            .unwrap_err();
        assert!(
            error.reason.contains("no longer clean and zero-residency"),
            "a conflicted entry is refused at the deletion boundary: {error:?}"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("conflicted.txt")).unwrap(),
            b"competing local bytes",
            "the conflicted entry is preserved untouched"
        );

        // The plan-level partial-files precondition refuses everything.
        let mut plan = abandon_plan(
            fixture.connection,
            unlink_entry(&fixture.root, dirty_item, "dirty.txt"),
        );
        plan.partial_files = 1;
        let error = runtime
            .abandon_unavailable(&fixture.root, &plan, true)
            .await
            .unwrap_err();
        assert!(
            error
                .reason
                .contains("partially resident files cannot be abandoned"),
            "a partially resident file always blocks the lossy removal: {error:?}"
        );

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// The HFDR-ownership guard: an entry that is not this connection's
    /// placeholder is never deleted, even when it is clean and its NTFS
    /// identity still matches the reviewed plan entry.
    #[tokio::test]
    async fn abandon_unavailable_refuses_entries_that_are_no_longer_owned_placeholders() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(
            fixture.root.join("foreign.txt"),
            b"not this connection's placeholder",
        )
        .unwrap();
        let item = local_item(&fixture, "foreign.txt").await;
        let (runtime, cancel) = unlink_runtime(&fixture);

        let entry = unlink_entry(&fixture.root, item, "foreign.txt");
        let error = runtime
            .abandon_unavailable(
                &fixture.root,
                &abandon_plan(fixture.connection, entry),
                true,
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.reason,
            "the entry is no longer this connection's placeholder; it is preserved untouched"
        );
        assert_eq!(error.files, vec!["foreign.txt".to_owned()]);
        assert_eq!(
            std::fs::read(fixture.root.join("foreign.txt")).unwrap(),
            b"not this connection's placeholder",
            "the foreign entry is preserved untouched"
        );

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn live_unlink_preserves_files_in_a_registered_root() {
        use crate::sync::{
            engine::{EngineConfig, SyncEngine, UnlinkMode, UnlinkOutcome},
            registry,
            test_support::connection_fixture,
        };
        use hfdrive_windows::filesystem::{
            RootContext, validate_sync_root, volume::placeholder_state,
        };

        let mut fixture = connection_fixture().await;
        let file = fixture.root.join("keep.txt");
        let bytes = b"keep these resident bytes";
        std::fs::write(&file, bytes).unwrap();
        local_item(&fixture, "keep.txt").await;
        let validated = validate_sync_root(
            &fixture.root,
            &RootContext {
                state_dir: fixture.directory.path().join("state"),
                configured_roots: Vec::new(),
                existing_sync_root_id: None,
            },
        )
        .unwrap();
        let pipe = hfdrive_windows::ipc::current_pipe_name().unwrap();
        let sid = pipe
            .strip_prefix(r"\\.\pipe\LOCAL\HFDrive.")
            .and_then(|name| name.strip_suffix(".v1"))
            .unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        // Automatic deletion is disabled before the registration-capable
        // call: `register_connection` writes the WinRT registration first and
        // the settings row after, so a failure in between — or an assertion
        // unwind later — must never delete the tree under a live
        // registration. Deletion is re-enabled only under a positive fenced
        // retirement proof.
        fixture.directory.disable_cleanup(true);
        let state = Arc::new(fixture.state);
        let engine = SyncEngine::new(
            EngineConfig {
                state_dir: fixture.directory.path().join("state"),
                user_sid: sid.to_owned(),
                device_id: DeviceId::new(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            state.clone(),
            Arc::new(Scheduler::new(Default::default())),
            CancellationToken::new(),
        );
        engine
            .insert_registered_runtime_for_test(runtime.clone(), cancel, &validated)
            .await;
        let mut setup_failure = None;
        let mut registered_root = None;
        let mut removal = None;
        match registry::register_connection(
            &fixture.account,
            fixture.connection,
            &validated,
            sid,
            "HF Drive unlink regression",
            env!("CARGO_PKG_VERSION"),
            registry::AdmissionGuard::always(),
        )
        .await
        {
            Err(error) => setup_failure = Some(format!("registration: {error:?}")),
            Ok(_) => match registry::connect_root(&validated, fixture.workspace) {
                Err(error) => setup_failure = Some(format!("root connection: {error}")),
                Ok(connected) => {
                    runtime.attach(connected).await;
                    registered_root = Some(query_file_state(&fixture.root));
                    removal = Some(
                        async {
                            let mode = UnlinkMode::SafeRemove;
                            let preview = engine.prepare_unlink(fixture.connection, mode).await?;
                            engine
                                .execute_unlink(fixture.connection, &preview, mode)
                                .await
                        }
                        .await,
                    );
                }
            },
        }
        let still_registered = hfdrive_windows::cfapi::sync_root_registered_at_path(&fixture.root);
        let still_configured = fixture.account.get_connection(fixture.connection).await;

        // The single epilogue covers registration failure, callback attach
        // failure and the positive removal path alike. Every worker and every
        // result settles before deletion is considered.
        let drained = engine.drain().await;
        let retirement = registry::unregister_connection(sid, fixture.connection, &fixture.root);
        drop(engine);
        let state_closed = match Arc::try_unwrap(state) {
            Ok(state) => state.close().await.map_err(|error| error.to_string()),
            Err(_) => Err("controller fixture still has a state owner".to_owned()),
        };
        let verification = (|| -> Result<(), String> {
            if let Some(error) = setup_failure {
                return Err(error);
            }
            let root = registered_root
                .expect("attached root has metadata")
                .map_err(|error| format!("registered-root metadata: {error:?}"))?;
            let flags = placeholder_state(root.identity.attributes, root.identity.reparse_tag);
            if !flags.is_placeholder() || !flags.is_sync_root() {
                return Err("registered root lacks Windows-owned placeholder metadata".to_owned());
            }
            let removal = removal
                .expect("attached root has a removal result")
                .map_err(|error| format!("safe removal: {error}"))?;
            if removal != UnlinkOutcome::Unlinked {
                return Err(format!("safe removal returned {removal:?}"));
            }
            if still_registered.map_err(|error| format!("registration query: {error:?}"))? {
                return Err("safe removal left the root registered".to_owned());
            }
            if still_configured
                .map_err(|error| format!("durable binding query: {error}"))?
                .is_some()
            {
                return Err("safe removal retained the durable binding".to_owned());
            }
            let retained = std::fs::read(&file).map_err(|error| format!("file read: {error}"))?;
            if retained != bytes {
                return Err("safe removal changed the resident bytes".to_owned());
            }
            Ok(())
        })();
        let mut failed = Vec::new();
        if let Err(error) = verification {
            failed.push(error);
        }
        if let Err(error) = drained {
            failed.push(format!("runtime drain: {error}"));
        }
        match retirement {
            Ok(retirement) if retirement.native_root_retired => {}
            Ok(_) => failed.push("registration retirement: native root still live".to_owned()),
            Err(error) => failed.push(format!("registration retirement: {error}")),
        }
        if let Err(error) = state_closed {
            failed.push(format!("state close: {error}"));
        }
        if !failed.is_empty() {
            let retained = fixture.directory.keep();
            panic!(
                "controller unlink fixture failed ({}); retained tree: {}",
                failed.join("; "),
                retained.display()
            );
        }
        fixture.directory.disable_cleanup(false);
        let path = fixture.directory.path().to_path_buf();
        if let Err(error) = fixture.directory.close() {
            panic!(
                "controller unlink fixture deletion failed at {}: {error}",
                path.display()
            );
        }
    }

    /// The residue scan gate: unregistration is withheld while a reviewed
    /// abandoned entry is still present; ordinary files are not residue, and
    /// once the abandoned entry is gone the complete scan may pass.
    #[tokio::test]
    async fn live_residue_blocks_until_every_reviewed_entry_is_gone() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(fixture.root.join("notes.txt"), b"ordinary local content").unwrap();
        let item = local_item(&fixture, "notes.txt").await;
        let (runtime, cancel) = unlink_runtime(&fixture);

        let identity = query_file_state(&fixture.root).unwrap().identity;
        // Ordinary files are not managed placeholder residue.
        runtime
            .live_residue(&fixture.root, &identity, &[])
            .expect("a root holding only ordinary files is clean");

        // A reviewed abandoned entry that is still on disk blocks unregistration.
        let entry = unlink_entry(&fixture.root, item, "notes.txt");
        let error = runtime
            .live_residue(&fixture.root, &identity, std::slice::from_ref(&entry))
            .expect_err("a live abandoned entry must block unregistration");
        assert_eq!(
            error.reason,
            "an abandoned entry is still present after removal"
        );
        assert_eq!(error.files, vec!["notes.txt".to_owned()]);

        // Once it is verifiably gone the scan completes and the gate passes.
        std::fs::remove_file(fixture.root.join("notes.txt")).unwrap();
        runtime
            .live_residue(&fixture.root, &identity, &[entry])
            .expect("the abandoned entry is gone and the residue scan completes");

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn residue_scan_refuses_an_empty_replacement_for_the_validated_root() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(fixture.root.join("original.txt"), b"preserve me").unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        let identity = query_file_state(&fixture.root).unwrap().identity;
        let moved = fixture.directory.path().join("original-with-content");
        std::fs::rename(&fixture.root, &moved).unwrap();
        std::fs::create_dir(&fixture.root).unwrap();
        let outcome = runtime.live_residue(&fixture.root, &identity, &[]);
        cancel.cancel();
        let disconnected = runtime.disconnect().await;
        std::fs::remove_dir(&fixture.root).unwrap();
        std::fs::rename(&moved, &fixture.root).unwrap();
        let state_closed = fixture.state.close().await;
        assert!(
            outcome.is_err(),
            "an empty replacement is not residue proof"
        );
        disconnected.unwrap();
        state_closed.unwrap();
        assert_eq!(
            std::fs::read(fixture.root.join("original.txt")).unwrap(),
            b"preserve me"
        );
    }

    /// Before any lossy work, dirty bytes are preserved as unique,
    /// metadata-checked, hash-verified recovery copies outside the root, and
    /// the source file is left untouched. Clean content is not exported.
    #[tokio::test]
    async fn dirty_bytes_are_preserved_as_verified_recovery_copies_before_lossy_work() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(
            fixture.root.join("dirty.txt"),
            b"unsynchronized local bytes",
        )
        .unwrap();
        std::fs::write(fixture.root.join("clean.txt"), b"already synchronized").unwrap();
        let dirty_item = local_item(&fixture, "dirty.txt").await;
        local_item(&fixture, "clean.txt").await;
        fixture
            .account
            .bump_observation(fixture.connection, dirty_item, None)
            .await
            .unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);

        let preserved = runtime
            .preserve_dirty_before_removal(&fixture.root)
            .await
            .unwrap();
        assert_eq!(
            preserved,
            vec!["dirty.txt".to_owned()],
            "only unsynchronized content is exported"
        );
        assert_eq!(
            std::fs::read(fixture.root.join("dirty.txt")).unwrap(),
            b"unsynchronized local bytes",
            "the source is left untouched"
        );

        // Exactly one recovery copy with its sidecar; the sidecar digest must
        // hash-verify against the copy's bytes on disk.
        let recovery_dir = fixture.directory.path().join("recovery");
        let mut copies = Vec::new();
        let mut sidecars = Vec::new();
        for entry in std::fs::read_dir(&recovery_dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") {
                sidecars.push(entry.path());
            } else {
                copies.push(entry.path());
            }
        }
        assert_eq!(copies.len(), 1, "exactly one recovery copy: {copies:?}");
        assert_eq!(sidecars.len(), 1, "exactly one sidecar: {sidecars:?}");
        let record: crate::sync::recovery::RecoverySource =
            serde_json::from_slice(&std::fs::read(&sidecars[0]).unwrap()).unwrap();
        let copied = std::fs::read(&copies[0]).unwrap();
        assert_eq!(copied, b"unsynchronized local bytes");
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(&copied);
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&digest);
        assert_eq!(
            record.sha256, expected,
            "the recovery copy is hash-verified against the preserved bytes"
        );
        assert_eq!(record.size, copied.len() as u64);
        assert_eq!(record.label, "dirty.txt");

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn observation_query_failure_is_conservatively_dirty() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        fixture.state.close().await.unwrap();
        assert!(
            <ConnectionRuntime<HeadOnlyRemote> as crate::sync::cfapi_pump::PumpHost<
                HeadOnlyRemote,
            >>::is_dirty(&*runtime, ItemId::new(),)
            .await,
            "a cleanliness query error must preserve the file"
        );
        runtime.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn failed_observation_is_returned_and_marks_persistence_failed() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        fixture.state.close().await.unwrap();
        let observed = <ConnectionRuntime<HeadOnlyRemote> as crate::sync::cfapi_pump::PumpHost<
            HeadOnlyRemote,
        >>::observe(
            &*runtime,
            vec![crate::sync::observe::RawObservation {
                relative_path: PathBuf::from("missing.txt"),
                action: hfdrive_windows::filesystem::WatchAction::Removed,
            }],
        )
        .await;
        assert_eq!(
            observed,
            Err(()),
            "a failed durable observation must reach the ACK path"
        );
        assert!(runtime.persistence_failed.load(Ordering::Acquire));
        runtime.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn missing_observation_is_conservatively_dirty() {
        use crate::sync::test_support::{HeadOnlyRemote, connection_fixture};
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        let item = local_item(&fixture, "unobserved.txt").await;
        assert!(
            <ConnectionRuntime<HeadOnlyRemote> as crate::sync::cfapi_pump::PumpHost<
                HeadOnlyRemote,
            >>::is_dirty(&*runtime, item,)
            .await,
            "missing cleanliness evidence requires preservation before deletion"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[test]
    fn dirty_freshness_requires_in_sync_state_and_a_matching_usn() {
        let observation = hfdrive_state::LocalObservation {
            connection_id: ConnectionId::new(),
            item_id: ItemId::new(),
            generation: 1,
            observed_usn: Some(41),
            dirty: false,
            pin_requested: false,
            pin_complete: false,
            excluded: false,
            scan_epoch: 0,
        };
        assert!(!dirty_or_stale(&observation, true, Some(41)));
        assert!(
            dirty_or_stale(&observation, false, Some(41)),
            "out-of-sync content is dirty"
        );
        assert!(
            dirty_or_stale(&observation, true, Some(42)),
            "a stale observed USN is dirty"
        );
        assert!(
            dirty_or_stale(&observation, true, None),
            "missing current USN evidence is dirty"
        );
        assert!(
            dirty_or_stale(
                &hfdrive_state::LocalObservation {
                    observed_usn: None,
                    ..observation.clone()
                },
                true,
                None,
            ),
            "missing durable USN evidence is dirty"
        );
        assert!(
            dirty_or_stale(
                &hfdrive_state::LocalObservation {
                    dirty: true,
                    ..observation
                },
                true,
                Some(41),
            ),
            "the durable dirty flag remains authoritative"
        );
    }

    #[tokio::test]
    async fn local_diagnostics_survive_work_recovery() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        runtime.health.send_replace(ConnectionHealth {
            last_error: Some(HealthError::Work("remote round failed".to_owned())),
            ..ConnectionHealth::default()
        });
        runtime.local_failure("local observation persistence is blocked");
        let health = runtime.health().await;
        assert!(matches!(health.last_error, Some(HealthError::Work(_))));
        assert!(matches!(
            health.local_error,
            Some(HealthError::LocalDiscovery(_))
        ));
        runtime.publish_health(&RoundOutcome::default());
        let health = runtime.health().await;
        assert!(
            matches!(health.last_error, Some(HealthError::LocalDiscovery(_))),
            "a work recovery never projects clean health while the local evidence stands"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// A manual-only round — a complete inventory whose only outstanding work
    /// is an exact manual Hub action — is a pending user action, never a
    /// provider failure and never current evidence; the projection persists
    /// across rounds until the action is done. Manual actions never mask
    /// other drift: the failure message counts exactly the drift that is not
    /// a manual action.
    #[tokio::test]
    async fn manual_only_rounds_project_pending_action_and_never_claim_current() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        let manual_only = RoundOutcome {
            ordinary_inventory_observed: true,
            ordinary_manual: 1,
            ..RoundOutcome::default()
        };
        for _ in 0..2 {
            // The same durable manual action re-observed by a later round:
            // still visible, still not a failure, still not current.
            runtime.publish_health(&manual_only);
            let health = runtime.health().await;
            assert!(
                !health.ordinary_current,
                "an outstanding manual action is never current evidence"
            );
            let error = health
                .last_error
                .as_ref()
                .expect("the action stays visible");
            assert!(
                !error.is_failure(),
                "an exact manual Hub action is not a provider failure: {error:?}"
            );
            assert!(
                error.message().contains("1 action(s) required in the Hub"),
                "{}",
                error.message()
            );
        }
        // Manual actions never mask the other drift count.
        runtime.publish_health(&RoundOutcome {
            ordinary_inventory_observed: true,
            ordinary_drift: 3,
            ordinary_manual: 2,
            ..RoundOutcome::default()
        });
        let health = runtime.health().await;
        assert!(!health.ordinary_current);
        let message = health.last_error.as_ref().unwrap().message();
        assert!(
            message.contains("1 unresolved change(s)"),
            "manual actions are subtracted from the drift count: {message}"
        );
        // The user acts: the next zero-manual round is current again.
        runtime.publish_health(&RoundOutcome {
            ordinary_inventory_observed: true,
            ..RoundOutcome::default()
        });
        assert!(runtime.health().await.ordinary_current);
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// A counts refresh holds no cloned snapshot across its await window:
    /// local evidence recorded while the counts reply is held survives the
    /// refresh (the update is atomic against the current health value). The
    /// interleaving is explicit — the reply is gated, the local failure is
    /// recorded, then the reply is released.
    #[tokio::test]
    async fn health_refresh_never_erases_local_evidence_recorded_in_its_await_window() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        let (reached, release) = install_counts_gate();
        let refresh = tokio::spawn({
            let runtime = runtime.clone();
            async move { runtime.refresh_health().await }
        });
        reached.await.unwrap();
        runtime.local_failure("local observation persistence is blocked");
        let _ = release.send(());
        refresh.await.unwrap();
        let health = runtime.health().await;
        assert!(
            matches!(health.local_error, Some(HealthError::LocalDiscovery(_))),
            "a counts refresh never erases local evidence recorded meanwhile"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    thread_local! {
        static COUNTS_GATE: std::cell::RefCell<
            Option<(tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>)>,
        > = const { std::cell::RefCell::new(None) };
    }

    /// Gates the counts reply inside `refresh_health`: returns the signal
    /// telling when the refresh reached the gate and the handle releasing the
    /// reply.
    pub(super) fn install_counts_gate() -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        COUNTS_GATE.with(|slot| *slot.borrow_mut() = Some((reached_tx, release_rx)));
        (reached_rx, release_tx)
    }

    pub(super) async fn counts_reply_gate() {
        let gate = COUNTS_GATE.with(|slot| slot.borrow_mut().take());
        if let Some((reached, release)) = gate {
            let _ = reached.send(());
            let _ = release.await;
        }
    }

    #[test]
    fn recovery_metadata_errors_are_not_treated_as_missing_files() {
        let error = recovery_live_state(Err(hfdrive_windows::filesystem::FsError::Win32 {
            operation: "test metadata query",
            code: 5,
        }))
        .unwrap_err();
        assert!(matches!(
            error,
            PublishError::LocalApply("recovery action metadata could not be read")
        ));
        assert!(matches!(
            recovery_live_state(Err(hfdrive_windows::filesystem::FsError::NotFound {
                path: PathBuf::from("already-gone.txt"),
            }))
            .unwrap(),
            crate::sync::apply::Probe::Missing
        ));
    }

    #[tokio::test]
    async fn delete_suppression_failure_is_visible_and_retryable() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        fixture.state.close().await.unwrap();
        crate::sync::cfapi_pump::PumpHost::void_delete_intents_for_present_items(&*runtime).await;
        assert!(runtime.persistence_failed.load(Ordering::Acquire));
        runtime.disconnect().await.unwrap();
    }

    #[tokio::test]
    async fn abandoned_delete_resumes_from_its_durable_completion_stage() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(fixture.root.join("present.txt"), b"local bytes remain").unwrap();
        let item_id = local_item(&fixture, "present.txt").await;
        let entry = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(item_id),
            None,
            None,
            0,
            &SyncIntent::Delete {
                item_id: *item_id.as_uuid(),
            },
        )
        .unwrap();
        let operation = entry.operation_id;
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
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
        let (runtime, _cancel) = unlink_runtime(&fixture);
        crate::sync::cfapi_pump::PumpHost::void_delete_intents_for_present_items(&*runtime).await;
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
        assert!(!runtime.persistence_failed.load(Ordering::Acquire));
        assert_eq!(
            std::fs::read(fixture.root.join("present.txt")).unwrap(),
            b"local bytes remain"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn disconnect_without_a_pump_cancels_and_joins_the_drive_worker() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, cancel) = unlink_runtime(&fixture);
        assert!(
            runtime
                .worker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_some()
        );
        runtime.disconnect().await.unwrap();
        assert!(cancel.is_cancelled());
        assert!(
            runtime
                .worker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_none()
        );
        fixture.state.close().await.unwrap();
    }

    async fn journaled_echo_action(
        fixture: &crate::sync::test_support::TestConnection,
        source: &str,
        target: Option<&str>,
    ) -> hfdrive_state::LocalAction {
        std::fs::write(fixture.root.join(source), b"committed provider bytes").unwrap();
        let item_id = local_item(fixture, source).await;
        let live = query_file_state(&fixture.root.join(source)).unwrap();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: hfdrive_core::ids::ActionId::new(),
                item_id: Some(item_id),
                kind: if target.is_some() {
                    hfdrive_state::LocalActionKind::Rename
                } else {
                    hfdrive_state::LocalActionKind::DeletePlaceholder
                },
                expected_file_id: Some(
                    live.identity
                        .file_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                ),
                expected_generation: Some(0),
                expected_usn: Some(
                    u64::try_from(live.usn.expect("NTFS echo fixture requires a USN")).unwrap(),
                ),
                old_version: None,
                new_version: None,
                source_path: Some(PathBuf::from(source)),
                target_path: target.map(PathBuf::from),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap()
    }

    async fn assert_action_observations_are_echoes(
        fixture: &crate::sync::test_support::TestConnection,
        runtime: &ConnectionRuntime<crate::sync::test_support::HeadOnlyRemote>,
        action: &hfdrive_state::LocalAction,
    ) {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use hfdrive_windows::filesystem::WatchAction;
        let item_id = action.item_id.unwrap();
        let source = action.source_path.as_ref().unwrap();
        let mut observations = vec![RawObservation {
            relative_path: source.clone(),
            action: if action.target_path.is_some() {
                WatchAction::RenamedFrom
            } else {
                WatchAction::Removed
            },
        }];
        if let Some(target) = &action.target_path {
            observations.push(RawObservation {
                relative_path: target.clone(),
                action: WatchAction::RenamedTo,
            });
            if hfdrive_windows::filesystem::names::windows_case_equivalent(
                &source.to_string_lossy(),
                &target.to_string_lossy(),
            ) {
                let intermediate =
                    crate::sync::apply::rename_intermediate(target, action.action_id);
                observations.push(RawObservation {
                    relative_path: intermediate,
                    action: WatchAction::RenamedFrom,
                });
            }
        }
        {
            let echo = runtime.echo.lock().await;
            for observation in &observations {
                assert_eq!(
                    classify_observation(
                        &fixture.account,
                        fixture.connection,
                        fixture.root_item,
                        &fixture.root,
                        &echo,
                        &observation.relative_path,
                        observation.action,
                        now_ms(),
                    )
                    .await,
                    Classification::Echo { item_id },
                    "provider fallout at {:?} must not become local work",
                    observation.relative_path,
                );
            }
        }
        runtime
            .ingest_observations(ObservationBatch {
                observations,
                rescan_required: false,
            })
            .await
            .unwrap();
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .account
                .observation(fixture.connection, item_id)
                .await
                .unwrap()
                .is_none()
        );
        assert!(runtime.pending_removals.lock().await.is_empty());
    }

    #[tokio::test]
    async fn in_progress_rename_and_delete_absorb_observations_without_an_echo_table() {
        use crate::sync::test_support::connection_fixture;
        for target in [Some("after.txt"), None] {
            let fixture = connection_fixture().await;
            let action = journaled_echo_action(&fixture, "before.txt", target).await;
            let (runtime, _cancel) = unlink_runtime(&fixture);
            fixture
                .account
                .set_local_action_state(
                    fixture.connection,
                    action.action_id,
                    LocalActionState::InProgress,
                )
                .await
                .unwrap();
            // Deterministically observe the interval after the effect landed
            // but before its durable completion/echo-table handoff.
            match target {
                Some(target) => {
                    std::fs::rename(fixture.root.join("before.txt"), fixture.root.join(target))
                        .unwrap()
                }
                None => std::fs::remove_file(fixture.root.join("before.txt")).unwrap(),
            }
            assert!(!runtime.echo.lock().await.in_window(action.item_id.unwrap()));
            assert_action_observations_are_echoes(&fixture, &runtime, &action).await;

            // Restart recovery closes the same landed action and reconstructs
            // the echo coverage; it never replays it as a new local intent.
            assert_eq!(runtime.recover_actions().await.unwrap(), 0);
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Recovered
            );
            assert!(runtime.echo.lock().await.in_window(action.item_id.unwrap()));
            assert_action_observations_are_echoes(&fixture, &runtime, &action).await;
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn provider_rename_and_delete_complete_echo_handoff_without_local_intents() {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use crate::sync::test_support::connection_fixture;
        use hfdrive_windows::filesystem::WatchAction;
        for (source, target, registry_advanced) in [
            ("before.txt", Some("after.txt"), false),
            ("case.txt", Some("CASE.txt"), false),
            ("deleted.txt", None, false),
            ("before.txt", Some("after.txt"), true),
            ("case.txt", Some("CASE.txt"), true),
            ("deleted.txt", None, true),
        ] {
            let fixture = connection_fixture().await;
            let action = journaled_echo_action(&fixture, source, target).await;
            let item_id = action.item_id.unwrap();
            let (runtime, cancel) = unlink_runtime(&fixture);
            // Exercise the retry handoff for an unmoved source whose target
            // does not alias it. Case-only spelling changes run below through
            // the real two-step executor instead.
            if target.is_none_or(|target| {
                !hfdrive_windows::filesystem::names::windows_case_equivalent(source, target)
            }) {
                fixture
                    .account
                    .set_local_action_state(
                        fixture.connection,
                        action.action_id,
                        LocalActionState::InProgress,
                    )
                    .await
                    .unwrap();
                assert_eq!(runtime.recover_actions().await.unwrap(), 0);
                assert_eq!(
                    fixture
                        .account
                        .local_action(fixture.connection, action.action_id)
                        .await
                        .unwrap()
                        .unwrap()
                        .state,
                    LocalActionState::Pending
                );
            }

            let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
                .account(fixture.account.account_key())
                .database();
            let reached_mutation = std::rc::Rc::new(std::cell::Cell::new(false));
            let reached = reached_mutation.clone();
            let connection = fixture.connection;
            let action_id = action.action_id;
            crate::sync::apply::seams::install_before_mutation(Box::new(move |_| {
                // Read the real durable journal at the exact mutation seam:
                // the transition must precede the filesystem effect.
                let raw = rusqlite::Connection::open(&database).unwrap();
                let state: String = raw.query_row(
                    "SELECT state FROM local_actions WHERE connection_id = ?1 AND action_id = ?2",
                    rusqlite::params![connection.as_bytes().as_slice(), action_id.as_bytes().as_slice()],
                    |row| row.get(0),
                ).unwrap();
                assert_eq!(state, "in_progress");
                reached.set(true);
            }));
            let context = runtime.round_context(&cancel);
            assert!(
                std::ptr::eq(context.echo, &runtime.echo),
                "rounds must use the observer's real table"
            );
            let outcome = crate::sync::publish::execute_pending_actions(&context)
                .await
                .unwrap();
            assert!(reached_mutation.get());
            assert_eq!(outcome.applied, 1);
            assert_eq!(outcome.requeued, 0);
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Applied
            );
            assert!(
                fixture
                    .account
                    .pending_local_actions(fixture.connection)
                    .await
                    .unwrap()
                    .is_empty()
            );
            assert!(runtime.echo.lock().await.in_window(item_id));
            match target {
                Some(target) => {
                    assert_eq!(
                        std::fs::read(fixture.root.join(target)).unwrap(),
                        b"committed provider bytes"
                    );
                    assert_eq!(
                        std::fs::read_dir(&fixture.root)
                            .unwrap()
                            .next()
                            .unwrap()
                            .unwrap()
                            .file_name(),
                        std::ffi::OsStr::new(target),
                    );
                }
                None => assert!(!fixture.root.join(source).exists()),
            }

            // The queued batch is covered both before the registry advances
            // and after it changes spelling or hides the tombstone.
            let mut item = fixture
                .account
                .item(fixture.connection, item_id)
                .await
                .unwrap()
                .unwrap();
            match target {
                Some(target) => {
                    item.name = target.to_owned();
                    item.name_key =
                        String::from_utf8(hfdrive_core::names::collision_key(target)).unwrap();
                }
                None => item.deleted = true,
            }
            if registry_advanced {
                fixture.account.upsert_item(item.clone()).await.unwrap();
            }
            assert_action_observations_are_echoes(&fixture, &runtime, &action).await;
            assert!(
                !runtime.echo.lock().await.in_window(item_id),
                "every observed path is consumed, not retained until a timeout"
            );
            if !registry_advanced {
                fixture.account.upsert_item(item).await.unwrap();
            }

            // Consumed coverage must not swallow a real edit or a new
            // occupant at the deleted name.
            let changed = PathBuf::from(target.unwrap_or(source));
            std::fs::write(
                fixture.root.join(&changed),
                b"new unsynchronized local content",
            )
            .unwrap();
            runtime
                .ingest_observations(ObservationBatch {
                    observations: vec![RawObservation {
                        relative_path: changed,
                        action: WatchAction::Modified,
                    }],
                    rescan_required: false,
                })
                .await
                .unwrap();
            let entries = fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap();
            assert_eq!(
                entries.len(),
                1,
                "only the subsequent genuine local edit creates work"
            );
            assert!(matches!(
                parse_intent(&entries[0]).unwrap(),
                SyncIntent::Content { .. } | SyncIntent::Create { .. }
            ));
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn scan_before_renamed_to_preserves_echo_coverage_without_a_move_intent() {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use crate::sync::test_support::connection_fixture;
        use hfdrive_windows::filesystem::WatchAction;
        for (source, target) in [("before.txt", "after.txt"), ("case.txt", "CASE.txt")] {
            let fixture = connection_fixture().await;
            let action = journaled_echo_action(&fixture, source, Some(target)).await;
            let item_id = action.item_id.unwrap();
            let (runtime, cancel) = unlink_runtime(&fixture);
            assert_eq!(
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await
                    .unwrap(),
                crate::sync::publish::LocalActionOutcome {
                    applied: 1,
                    requeued: 0
                },
            );
            let mut item = fixture
                .account
                .item(fixture.connection, item_id)
                .await
                .unwrap()
                .unwrap();
            item.name = target.to_owned();
            item.name_key = String::from_utf8(hfdrive_core::names::collision_key(target)).unwrap();
            fixture.account.upsert_item(item).await.unwrap();

            let mut first_events = vec![RawObservation {
                relative_path: source.into(),
                action: WatchAction::RenamedFrom,
            }];
            if let Some(intermediate) = crate::sync::apply::case_rename_intermediate(&action) {
                first_events.push(RawObservation {
                    relative_path: intermediate,
                    action: WatchAction::RenamedFrom,
                });
            }
            runtime
                .ingest_observations(ObservationBatch {
                    observations: first_events,
                    rescan_required: false,
                })
                .await
                .unwrap();

            // The metadata scan reaches the completed target while its
            // RenamedTo notification is still queued behind the source event.
            runtime
                .ingest_observations_from(
                    ObservationBatch {
                        observations: vec![RawObservation {
                            relative_path: target.into(),
                            action: WatchAction::Modified,
                        }],
                        rescan_required: false,
                    },
                    ObservationSource::Scan,
                )
                .await
                .unwrap();
            assert!(runtime.echo.lock().await.in_window(item_id));
            {
                let echo = runtime.echo.lock().await;
                assert_eq!(
                    classify_observation(
                        &fixture.account,
                        fixture.connection,
                        fixture.root_item,
                        &fixture.root,
                        &echo,
                        Path::new(target),
                        WatchAction::RenamedTo,
                        now_ms(),
                    )
                    .await,
                    Classification::Echo { item_id }
                );
            }
            runtime
                .ingest_observations(ObservationBatch {
                    observations: vec![RawObservation {
                        relative_path: target.into(),
                        action: WatchAction::RenamedTo,
                    }],
                    rescan_required: false,
                })
                .await
                .unwrap();
            assert!(
                !runtime.echo.lock().await.in_window(item_id),
                "only the queued target notification consumes its path"
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty(),
                "the scan must not turn the delayed RenamedTo into a local move"
            );
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, item_id)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(runtime.pending_removals.lock().await.is_empty());
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn partial_case_only_rename_recovers_without_delete_or_create_intents() {
        use crate::sync::observe::{ObservationBatch, RawObservation};
        use crate::sync::test_support::connection_fixture;
        use hfdrive_windows::filesystem::WatchAction;
        for restart in [false, true] {
            let fixture = connection_fixture().await;
            let action = journaled_echo_action(&fixture, "case.txt", Some("CASE.txt")).await;
            let intermediate = crate::sync::apply::case_rename_intermediate(&action).unwrap();
            fixture
                .account
                .set_local_action_state(
                    fixture.connection,
                    action.action_id,
                    LocalActionState::InProgress,
                )
                .await
                .unwrap();
            // Stop after exactly the first filesystem hop. This reproduces
            // both a failed second hop and a crash before journal completion.
            std::fs::rename(
                fixture.root.join("case.txt"),
                fixture.root.join(&intermediate),
            )
            .unwrap();
            let (runtime, cancel) = unlink_runtime(&fixture);
            if restart {
                assert_eq!(runtime.recover_actions().await.unwrap(), 0);
            } else {
                fixture
                    .account
                    .set_local_action_state(
                        fixture.connection,
                        action.action_id,
                        LocalActionState::Pending,
                    )
                    .await
                    .unwrap();
            }
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );
            assert!(!runtime.echo.lock().await.in_window(action.item_id.unwrap()));
            runtime
                .ingest_observations(ObservationBatch {
                    observations: vec![
                        RawObservation {
                            relative_path: "case.txt".into(),
                            action: WatchAction::RenamedFrom,
                        },
                        RawObservation {
                            relative_path: intermediate.clone(),
                            action: WatchAction::RenamedTo,
                        },
                        RawObservation {
                            relative_path: "CASE.txt".into(),
                            action: WatchAction::Removed,
                        },
                    ],
                    rescan_required: false,
                })
                .await
                .unwrap();
            assert!(runtime.pending_removals.lock().await.is_empty());
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty(),
                "the provider's intermediate is neither an unrelated create nor a local deletion"
            );
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, action.item_id.unwrap())
                    .await
                    .unwrap()
                    .is_none(),
                "provider fallout must not change the guarded generation"
            );

            let outcome =
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await
                    .unwrap();
            assert_eq!(
                outcome,
                crate::sync::publish::LocalActionOutcome {
                    applied: 1,
                    requeued: 0
                }
            );
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Applied
            );
            assert!(!fixture.root.join(&intermediate).exists());
            assert_eq!(
                std::fs::read(fixture.root.join("CASE.txt")).unwrap(),
                b"committed provider bytes"
            );
            assert_eq!(
                std::fs::read_dir(&fixture.root)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .file_name(),
                std::ffi::OsStr::new("CASE.txt")
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn unreadable_case_rename_intermediate_stays_pending_without_a_delete_intent() {
        use crate::sync::test_support::connection_fixture;
        use std::os::windows::fs::OpenOptionsExt;
        for restart in [false, true] {
            let fixture = connection_fixture().await;
            let action = journaled_echo_action(&fixture, "case.txt", Some("CASE.txt")).await;
            let intermediate = crate::sync::apply::case_rename_intermediate(&action).unwrap();
            fixture
                .account
                .set_local_action_state(
                    fixture.connection,
                    action.action_id,
                    LocalActionState::InProgress,
                )
                .await
                .unwrap();
            std::fs::rename(
                fixture.root.join("case.txt"),
                fixture.root.join(&intermediate),
            )
            .unwrap();
            let held = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(fixture.root.join(&intermediate))
                .unwrap();
            assert_eq!(
                crate::sync::apply::probe(&fixture.root.join("case.txt")),
                crate::sync::apply::Probe::Missing
            );
            assert_eq!(
                crate::sync::apply::probe(&fixture.root.join(&intermediate)),
                crate::sync::apply::Probe::Unreadable
            );
            let (runtime, cancel) = unlink_runtime(&fixture);
            if restart {
                assert_eq!(runtime.recover_actions().await.unwrap(), 0);
            } else {
                fixture
                    .account
                    .set_local_action_state(
                        fixture.connection,
                        action.action_id,
                        LocalActionState::Pending,
                    )
                    .await
                    .unwrap();
            }
            assert!(matches!(
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await,
                Err(PublishError::LocalApply(_)),
            ));
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Pending
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty(),
                "an unreadable intermediate is not evidence that the original was deleted"
            );
            assert!(
                fixture
                    .account
                    .observation(fixture.connection, action.item_id.unwrap())
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(!runtime.echo.lock().await.in_window(action.item_id.unwrap()));

            // Once inspection is possible, the same journal resumes the
            // second hop even though the original name is still missing.
            drop(held);
            assert_eq!(
                std::fs::read(fixture.root.join(&intermediate)).unwrap(),
                b"committed provider bytes"
            );
            assert_eq!(
                crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                    .await
                    .unwrap(),
                crate::sync::publish::LocalActionOutcome {
                    applied: 1,
                    requeued: 0
                },
            );
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, action.action_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Applied
            );
            assert!(!fixture.root.join(&intermediate).exists());
            assert_eq!(
                std::fs::read(fixture.root.join("CASE.txt")).unwrap(),
                b"committed provider bytes"
            );
            assert!(
                fixture
                    .account
                    .list_outbox(fixture.connection, None, 100)
                    .await
                    .unwrap()
                    .is_empty()
            );
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn pending_case_rename_does_not_hide_foreign_intermediate_or_unrelated_creation() {
        use crate::sync::test_support::connection_fixture;
        use hfdrive_windows::filesystem::WatchAction;
        let fixture = connection_fixture().await;
        let action = journaled_echo_action(&fixture, "case.txt", Some("CASE.txt")).await;
        let intermediate = crate::sync::apply::case_rename_intermediate(&action).unwrap();
        std::fs::rename(
            fixture.root.join("case.txt"),
            fixture.directory.path().join("preserved.txt"),
        )
        .unwrap();
        std::fs::write(
            fixture.root.join(&intermediate),
            b"foreign intermediate bytes",
        )
        .unwrap();
        std::fs::write(fixture.root.join("unrelated.txt"), b"new user file").unwrap();
        let (runtime, _cancel) = unlink_runtime(&fixture);
        let echo = runtime.echo.lock().await;
        for path in [intermediate.as_path(), Path::new("unrelated.txt")] {
            assert!(
                matches!(classify_observation(
                &fixture.account, fixture.connection, fixture.root_item, &fixture.root,
                &echo, path, WatchAction::Added, now_ms(),
            ).await, Classification::Created { item_id, .. } if Some(item_id) != action.item_id),
                "a pending rename suppresses only its proven same-object intermediate"
            );
        }
        drop(echo);
        assert_eq!(
            std::fs::read(fixture.root.join(&intermediate)).unwrap(),
            b"foreign intermediate bytes"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn failed_local_execution_restores_pending_without_registering_an_echo() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let item_id = ItemId::new();
        let action = fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: hfdrive_core::ids::ActionId::new(),
                item_id: Some(item_id),
                kind: hfdrive_state::LocalActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: None,
                target_path: Some(PathBuf::from("unregistered.txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        // Missing durable target metadata is an execution error, not a
        // successful apply and not evidence for a replacement local intent.
        let error = crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            PublishError::LocalApply("journaled action references an unknown item")
        ));
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action.action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Pending
        );
        assert!(!runtime.echo.lock().await.in_window(item_id));
        assert!(!fixture.root.join("unregistered.txt").exists());
        assert!(
            fixture
                .account
                .list_outbox(fixture.connection, None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .account
                .work_error(
                    fixture.connection,
                    hfdrive_state::WorkErrorKind::Action,
                    *action.action_id.as_uuid(),
                )
                .await
                .unwrap()
                .is_some()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn requeued_actions_schedule_a_fresh_scan_without_blocking_completion() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        std::fs::write(fixture.root.join("changed.txt"), b"new local bytes").unwrap();
        let action_id = hfdrive_core::ids::ActionId::new();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(ItemId::new()),
                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                expected_file_id: Some("00000000000000000000000000000000".to_owned()),
                expected_generation: Some(1),
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: Some(PathBuf::from("changed.txt")),
                target_path: None,
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();
        let (runtime, _cancel) = unlink_runtime(&fixture);
        assert_eq!(runtime.recover_actions().await.unwrap(), 1);
        assert!(runtime.scan_requested.load(Ordering::Acquire));
        assert!(runtime.reconcile_requested.load(Ordering::Acquire));
        assert!(
            fixture
                .account
                .pending_local_actions(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        let actions = fixture
            .account
            .list_local_actions(fixture.connection, None)
            .await
            .unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].state, LocalActionState::Requeued);
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn registry_path_uses_the_complete_root_to_item_ancestry() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let directory = ItemId::new();
        let file = ItemId::new();
        for (item_id, parent_id, name) in [
            (directory, Some(fixture.root_item), "folder"),
            (file, Some(directory), "report.txt"),
        ] {
            fixture
                .account
                .upsert_item(hfdrive_state::ItemRecord {
                    connection_id: fixture.connection,
                    item_id,
                    parent_id,
                    name: name.to_owned(),
                    name_key: name.to_owned(),
                    kind: hfdrive_state::ItemKind::File,
                    revision: OperationId::new(),
                    content_version_id: None,
                    deleted: false,
                    metadata_json: serde_json::json!({}),
                })
                .await
                .unwrap();
        }
        assert_eq!(
            registry_path(&fixture.account, fixture.connection, file).await,
            Some(PathBuf::from("folder").join("report.txt"))
        );
        fixture.state.close().await.unwrap();
    }

    // ---- F3: one pending-action query per apply pass ------------

    /// A remote-to-local entry whose item still carries a pending journaled
    /// action is never closed. The pass asks **once** for the blocking set and
    /// reuses it for every entry, so N entries cost one query, not N.
    #[tokio::test]
    async fn apply_pass_queries_pending_actions_once_and_skips_blocked_items() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, cancel) = unlink_runtime(&fixture);

        // Two entries in `LocalApplyPending`: one blocked by a pending action,
        // one free to close.
        let blocked_item = local_item(&fixture, "blocked.txt").await;
        let free_item = local_item(&fixture, "free.txt").await;
        let mut operations = Vec::new();
        let candidate = hfdrive_core::ids::CommitId::new();
        for item_id in [blocked_item, free_item] {
            let entry = intent_entry(
                fixture.connection,
                OperationId::new(),
                Some(item_id),
                None,
                None,
                0,
                &SyncIntent::Delete {
                    item_id: *item_id.as_uuid(),
                },
            )
            .unwrap();
            let operation = entry.operation_id;
            fixture
                .account
                .record_observed_work(None, entry, None)
                .await
                .unwrap();
            for transition in [
                hfdrive_state::OutboxTransition::MetadataReady {
                    candidate_commit: candidate,
                    candidate_head_json: serde_json::json!({}),
                    expected_etag: "\"fixture\"".to_owned(),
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
            operations.push(operation);
        }
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(candidate),
            )
            .await
            .unwrap();
        // The blocking action is journaled for the first item only.
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: hfdrive_core::ids::ActionId::new(),
                item_id: Some(blocked_item),
                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                expected_file_id: Some("00000000000000000000000000000000".to_owned()),
                expected_generation: Some(1),
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: None,
                target_path: Some(PathBuf::from("blocked.txt")),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();

        let ctx_cancel = CancellationToken::new();
        let ctx = runtime.round_context(&ctx_cancel);
        runtime.apply_pass(&ctx).await;

        let state = |operation| fixture.account.outbox_entry(fixture.connection, operation);
        assert_eq!(
            state(operations[0]).await.unwrap().unwrap().state,
            OutboxState::LocalApplyPending,
            "an item with a pending journaled action is never closed"
        );
        assert_eq!(
            state(operations[1]).await.unwrap().unwrap().state,
            OutboxState::Complete,
            "an unblocked entry closes normally"
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn apply_pass_completes_requeued_replacement_and_releases_other_entries() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let item = local_item(&fixture, "missing.txt").await;
        let action_id = hfdrive_core::ids::ActionId::new();
        let replacement = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(item),
                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                expected_file_id: None,
                expected_generation: Some(0),
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: Some("missing.txt".into()),
                target_path: Some("missing.txt".into()),
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        let ctx = runtime.round_context(&cancel);
        runtime.apply_pass(&ctx).await;
        let replacement_entry = fixture
            .account
            .outbox_entry(fixture.connection, replacement)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replacement_entry.state, OutboxState::Observed);

        async fn ready(
            fixture: &crate::sync::test_support::TestConnection,
            operation: OperationId,
        ) -> hfdrive_core::ids::CommitId {
            let candidate = hfdrive_core::ids::CommitId::new();
            for transition in [
                hfdrive_state::OutboxTransition::MetadataReady {
                    candidate_commit: candidate,
                    candidate_head_json: serde_json::json!({}),
                    expected_etag: "\"fixture\"".to_owned(),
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
            candidate
        }
        let original = OperationId::new();
        fixture
            .account
            .record_observed_work(
                None,
                intent_entry(
                    fixture.connection,
                    original,
                    Some(item),
                    None,
                    None,
                    replacement_entry.observed_generation,
                    &SyncIntent::Delete {
                        item_id: *item.as_uuid(),
                    },
                )
                .unwrap(),
                None,
            )
            .await
            .unwrap();
        let original_candidate = ready(&fixture, original).await;
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(original_candidate),
            )
            .await
            .unwrap();
        runtime.apply_pass(&ctx).await;
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, original)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::LocalApplyPending,
            "unfinished replacement work still blocks another operation"
        );

        let replacement_candidate = ready(&fixture, replacement).await;
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(replacement_candidate),
            )
            .await
            .unwrap();
        runtime.apply_pass(&ctx).await;
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, replacement)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "the replacement cannot be its own blocker"
        );
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(original_candidate),
            )
            .await
            .unwrap();
        runtime.apply_pass(&ctx).await;
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, original)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "a terminal replacement releases other completion"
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
            "retained recovery history cannot be a stale blocker"
        );
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn apply_pass_matches_cross_item_replacement_by_operation_id() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let original_item = local_item(&fixture, "occupied.txt").await;
        std::fs::write(fixture.root.join("occupied.txt"), b"occupant").unwrap();
        let action_id = hfdrive_core::ids::ActionId::new();
        let replacement = OperationId::from_uuid(*action_id.as_uuid()).unwrap();
        fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id,
                item_id: Some(original_item),
                kind: hfdrive_state::LocalActionKind::CreatePlaceholder,
                expected_file_id: None,
                expected_generation: Some(0),
                expected_usn: None,
                old_version: None,
                new_version: Some(VersionId::new()),
                source_path: Some("occupied.txt".into()),
                target_path: Some("occupied.txt".into()),
                recovery_path: None,
                state: LocalActionState::Requeued,
            })
            .await
            .unwrap();
        let original = OperationId::new();
        fixture
            .account
            .record_observed_work(
                None,
                intent_entry(
                    fixture.connection,
                    original,
                    Some(original_item),
                    None,
                    None,
                    0,
                    &SyncIntent::Delete {
                        item_id: *original_item.as_uuid(),
                    },
                )
                .unwrap(),
                None,
            )
            .await
            .unwrap();
        let original_candidate = hfdrive_core::ids::CommitId::new();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: original_candidate,
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::Published,
            hfdrive_state::OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, original, transition)
                .await
                .unwrap();
        }
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(original_candidate),
            )
            .await
            .unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);
        let ctx = runtime.round_context(&cancel);
        runtime.apply_pass(&ctx).await;
        let replacement_entry = fixture
            .account
            .outbox_entry(fixture.connection, replacement)
            .await
            .unwrap()
            .unwrap();
        let replacement_item = replacement_entry.item_id.unwrap();
        assert_ne!(replacement_item, original_item);
        assert_eq!(replacement_entry.state, OutboxState::Observed);
        let database = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"))
            .account(fixture.account.account_key())
            .database();
        let raw = rusqlite::Connection::open(database).unwrap();
        raw.execute(
            "UPDATE outbox SET created_at_ms = 1 WHERE operation_id = ?1",
            rusqlite::params![original.as_uuid().as_bytes().as_slice()],
        )
        .unwrap();
        raw.execute(
            "UPDATE outbox SET created_at_ms = 2 WHERE operation_id = ?1",
            rusqlite::params![replacement.as_uuid().as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, original)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::LocalApplyPending,
            "the unfinished cross-item replacement still blocks the original"
        );
        let replacement_candidate = hfdrive_core::ids::CommitId::new();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: replacement_candidate,
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::Published,
            hfdrive_state::OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, replacement, transition)
                .await
                .unwrap();
        }
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(replacement_candidate),
            )
            .await
            .unwrap();
        runtime.apply_pass(&ctx).await;
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, replacement)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete
        );
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, original)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::LocalApplyPending,
            "the original was visited before its replacement completed in this pass"
        );
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(original_candidate),
            )
            .await
            .unwrap();
        runtime.apply_pass(&ctx).await;
        assert_eq!(
            fixture
                .account
                .outbox_entry(fixture.connection, original)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::Complete,
            "completion follows the replacement operation ID across item IDs"
        );
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Requeued
        );
        let echo = runtime.echo.lock().await;
        assert!(!echo.in_window(original_item));
        assert!(!echo.in_window(replacement_item));
        drop(echo);
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn recovery_retries_child_update_at_guarded_target_after_parent_rename() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        std::fs::create_dir(fixture.root.join("before")).unwrap();
        let source = PathBuf::from("before").join("child.txt");
        let target = PathBuf::from("after").join("child.txt");
        std::fs::write(fixture.root.join(&source), b"committed bytes").unwrap();
        let live = query_file_state(&fixture.root.join(&source)).unwrap();
        let item = ItemId::new();
        let usn =
            u64::try_from(live.usn.expect("the NTFS regression requires a real USN")).unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, item, Some(usn))
            .await
            .unwrap();
        let action = fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: hfdrive_core::ids::ActionId::new(),
                item_id: Some(item),
                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                expected_file_id: Some(
                    live.identity
                        .file_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                ),
                expected_generation: Some(observation.generation),
                expected_usn: Some(usn),
                old_version: Some(VersionId::new()),
                new_version: Some(VersionId::new()),
                source_path: Some(source),
                target_path: Some(target.clone()),
                recovery_path: None,
                state: LocalActionState::InProgress,
            })
            .await
            .unwrap();
        std::fs::rename(fixture.root.join("before"), fixture.root.join("after")).unwrap();
        let (runtime, _) = unlink_runtime(&fixture);
        assert_eq!(runtime.recover_actions().await.unwrap(), 0);
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action.action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Pending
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
            std::fs::read(fixture.root.join(target)).unwrap(),
            b"committed bytes"
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn recovery_preserves_relocated_child_at_the_path_it_inspected() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        std::fs::create_dir(fixture.root.join("before")).unwrap();
        let source = PathBuf::from("before").join("child.txt");
        let target = PathBuf::from("after").join("child.txt");
        std::fs::write(fixture.root.join(&source), b"relocated nonempty bytes").unwrap();
        let live = query_file_state(&fixture.root.join(&source)).unwrap();
        let item = ItemId::new();
        let usn =
            u64::try_from(live.usn.expect("the NTFS regression requires a real USN")).unwrap();
        let observation = fixture
            .account
            .bump_observation(fixture.connection, item, Some(usn))
            .await
            .unwrap();
        let action = fixture
            .account
            .record_local_action(hfdrive_state::LocalAction {
                connection_id: fixture.connection,
                action_id: hfdrive_core::ids::ActionId::new(),
                item_id: Some(item),
                kind: hfdrive_state::LocalActionKind::DeletePlaceholder,
                expected_file_id: Some(
                    live.identity
                        .file_id
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect(),
                ),
                expected_generation: Some(observation.generation),
                expected_usn: Some(usn),
                old_version: Some(VersionId::new()),
                new_version: None,
                source_path: Some(source),
                target_path: Some(target.clone()),
                recovery_path: None,
                state: LocalActionState::InProgress,
            })
            .await
            .unwrap();
        std::fs::rename(fixture.root.join("before"), fixture.root.join("after")).unwrap();
        let (runtime, cancel) = unlink_runtime(&fixture);

        assert_eq!(runtime.recover_actions().await.unwrap(), 0);
        assert_eq!(
            fixture
                .account
                .local_action(fixture.connection, action.action_id)
                .await
                .unwrap()
                .unwrap()
                .state,
            LocalActionState::Pending
        );
        let recovery = fixture.directory.path().join("recovery");
        let copies: Vec<_> = std::fs::read_dir(&recovery)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "recovered")
            })
            .collect();
        assert_eq!(copies.len(), 1);
        assert_eq!(
            std::fs::read(&copies[0]).unwrap(),
            b"relocated nonempty bytes",
            "preservation reads the relocated file, not the missing old path"
        );
        assert_eq!(
            crate::sync::publish::execute_pending_actions(&runtime.round_context(&cancel))
                .await
                .unwrap()
                .applied,
            1
        );
        assert!(!fixture.root.join(target).exists());
        assert!(
            fixture
                .account
                .list_active_outbox(fixture.connection, u32::MAX)
                .await
                .unwrap()
                .is_empty()
        );
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn combined_resolve_startup_recognizes_old_and_installed_hfdr_identities() {
        for update_landed in [false, true] {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let original = local_item(&fixture, "old.txt").await;
            let copy = local_item(&fixture, "old.txt").await;
            let old_version = VersionId::new();
            let new_version = VersionId::new();
            let mut original_row = fixture
                .account
                .item(fixture.connection, original)
                .await
                .unwrap()
                .unwrap();
            original_row.content_version_id = Some(old_version);
            fixture.account.upsert_item(original_row).await.unwrap();
            std::fs::write(fixture.root.join("old.txt"), b"resolve bytes").unwrap();
            let old_identity = hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                fixture.workspace,
                original,
                old_version,
            );
            let before = query_file_state(&fixture.root.join("old.txt")).unwrap();
            let observation = fixture
                .account
                .bump_observation(
                    fixture.connection,
                    copy,
                    before.usn.and_then(|usn| u64::try_from(usn).ok()),
                )
                .await
                .unwrap();
            let rename_id = hfdrive_core::ids::ActionId::new();
            let update_id = crate::sync::plan::post_rename_update_id(rename_id).unwrap();
            fixture
                .account
                .record_local_action(hfdrive_state::LocalAction {
                    connection_id: fixture.connection,
                    action_id: rename_id,
                    item_id: Some(copy),
                    kind: hfdrive_state::LocalActionKind::Rename,
                    expected_file_id: Some(
                        before
                            .identity
                            .file_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect(),
                    ),
                    expected_generation: Some(observation.generation),
                    expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
                    old_version: Some(old_version),
                    new_version: Some(new_version),
                    source_path: Some(PathBuf::from("old.txt")),
                    target_path: Some(PathBuf::from("new.txt")),
                    recovery_path: None,
                    state: LocalActionState::InProgress,
                })
                .await
                .unwrap();
            std::fs::rename(fixture.root.join("old.txt"), fixture.root.join("new.txt")).unwrap();
            crate::sync::apply::seams::install_proof_identity(
                &fixture.root.join("new.txt"),
                old_identity,
            );
            let moved = query_file_state(&fixture.root.join("new.txt")).unwrap();
            fixture
                .account
                .record_local_action(hfdrive_state::LocalAction {
                    connection_id: fixture.connection,
                    action_id: update_id,
                    item_id: Some(copy),
                    kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                    expected_file_id: Some(
                        before
                            .identity
                            .file_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect(),
                    ),
                    expected_generation: Some(observation.generation),
                    expected_usn: moved.usn.and_then(|usn| u64::try_from(usn).ok()),
                    old_version: Some(old_version),
                    new_version: Some(new_version),
                    source_path: Some(PathBuf::from("new.txt")),
                    target_path: Some(PathBuf::from("new.txt")),
                    recovery_path: None,
                    state: LocalActionState::InProgress,
                })
                .await
                .unwrap();
            if update_landed {
                let new_identity = hfdrive_windows::cfapi::identity::PlaceholderIdentity::file(
                    fixture.workspace,
                    copy,
                    new_version,
                );
                crate::sync::apply::seams::install_proof_identity(
                    &fixture.root.join("new.txt"),
                    new_identity,
                );
            }
            let (runtime, _) = unlink_runtime(&fixture);

            assert_eq!(runtime.recover_actions().await.unwrap(), 0);
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, rename_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                LocalActionState::Recovered,
                "the conflict copy's pre-update placeholder still names the original item"
            );
            assert_eq!(
                fixture
                    .account
                    .local_action(fixture.connection, update_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                if update_landed {
                    LocalActionState::Recovered
                } else {
                    LocalActionState::Pending
                }
            );
            assert!(
                fixture
                    .account
                    .list_active_outbox(fixture.connection, u32::MAX)
                    .await
                    .unwrap()
                    .is_empty(),
                "neither completed phase manufactures a replacement edit"
            );
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn combined_resolve_startup_requires_post_move_evidence() {
        #[derive(Clone, Copy)]
        enum Stage {
            BeforeRename,
            AfterRenameWithoutEvidence,
            AfterRenameWithEvidence,
        }
        for stage in [
            Stage::BeforeRename,
            Stage::AfterRenameWithoutEvidence,
            Stage::AfterRenameWithEvidence,
        ] {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let item = local_item(&fixture, "old.txt").await;
            std::fs::write(fixture.root.join("old.txt"), b"A").unwrap();
            let before = query_file_state(&fixture.root.join("old.txt")).unwrap();
            let observation = fixture
                .account
                .bump_observation(
                    fixture.connection,
                    item,
                    before.usn.and_then(|usn| u64::try_from(usn).ok()),
                )
                .await
                .unwrap();
            let rename_id = hfdrive_core::ids::ActionId::new();
            let old_version = VersionId::new();
            let new_version = VersionId::new();
            let rename = fixture
                .account
                .record_local_action(hfdrive_state::LocalAction {
                    connection_id: fixture.connection,
                    action_id: rename_id,
                    item_id: Some(item),
                    kind: hfdrive_state::LocalActionKind::Rename,
                    expected_file_id: Some(
                        before
                            .identity
                            .file_id
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect(),
                    ),
                    expected_generation: Some(observation.generation),
                    expected_usn: before.usn.and_then(|usn| u64::try_from(usn).ok()),
                    old_version: Some(old_version),
                    new_version: Some(new_version),
                    source_path: Some(PathBuf::from("old.txt")),
                    target_path: Some(PathBuf::from("new.txt")),
                    recovery_path: None,
                    state: LocalActionState::InProgress,
                })
                .await
                .unwrap();
            let update_id = crate::sync::plan::post_rename_update_id(rename_id).unwrap();
            match stage {
                Stage::BeforeRename => {
                    std::fs::write(fixture.root.join("old.txt"), b"before restart edit").unwrap();
                }
                Stage::AfterRenameWithoutEvidence | Stage::AfterRenameWithEvidence => {
                    std::fs::rename(fixture.root.join("old.txt"), fixture.root.join("new.txt"))
                        .unwrap();
                    if matches!(stage, Stage::AfterRenameWithEvidence) {
                        let moved = query_file_state(&fixture.root.join("new.txt")).unwrap();
                        fixture
                            .account
                            .record_local_action(hfdrive_state::LocalAction {
                                connection_id: fixture.connection,
                                action_id: update_id,
                                item_id: Some(item),
                                kind: hfdrive_state::LocalActionKind::UpdatePlaceholder,
                                expected_file_id: rename.expected_file_id.clone(),
                                expected_generation: rename.expected_generation,
                                expected_usn: moved.usn.and_then(|usn| u64::try_from(usn).ok()),
                                old_version: Some(old_version),
                                new_version: Some(new_version),
                                source_path: Some(PathBuf::from("new.txt")),
                                target_path: Some(PathBuf::from("new.txt")),
                                recovery_path: None,
                                state: LocalActionState::InProgress,
                            })
                            .await
                            .unwrap();
                    }
                    std::fs::write(fixture.root.join("new.txt"), b"after restart edit").unwrap();
                }
            }
            let (runtime, cancel) = unlink_runtime(&fixture);
            assert_eq!(runtime.recover_actions().await.unwrap(), 1);
            let recovered_rename = fixture
                .account
                .local_action(fixture.connection, rename_id)
                .await
                .unwrap()
                .unwrap();
            let update = fixture
                .account
                .local_action(fixture.connection, update_id)
                .await
                .unwrap();
            match stage {
                Stage::BeforeRename => {
                    assert_eq!(recovered_rename.state, LocalActionState::Requeued);
                    assert_eq!(
                        std::fs::read(fixture.root.join("old.txt")).unwrap(),
                        b"before restart edit"
                    );
                }
                Stage::AfterRenameWithoutEvidence => {
                    assert_eq!(recovered_rename.state, LocalActionState::Requeued);
                    assert!(update.is_none());
                    assert_eq!(
                        std::fs::read(fixture.root.join("new.txt")).unwrap(),
                        b"after restart edit"
                    );
                    let handoff = crate::sync::publish::execute_pending_actions(
                        &runtime.round_context(&cancel),
                    )
                    .await
                    .unwrap();
                    assert_eq!(handoff.requeued, 1);
                    let replacement = OperationId::from_uuid(*rename_id.as_uuid()).unwrap();
                    assert!(
                        fixture
                            .account
                            .outbox_entry(fixture.connection, replacement)
                            .await
                            .unwrap()
                            .is_some(),
                        "recovery binds the edited destination instead of inferring a source deletion"
                    );
                }
                Stage::AfterRenameWithEvidence => {
                    assert_eq!(recovered_rename.state, LocalActionState::Recovered);
                    assert_eq!(update.unwrap().state, LocalActionState::Requeued);
                    assert_eq!(
                        std::fs::read(fixture.root.join("new.txt")).unwrap(),
                        b"after restart edit"
                    );
                }
            }
            runtime.disconnect().await.unwrap();
            fixture.state.close().await.unwrap();
        }
    }

    /// A failed pending-action query fails closed: the pass closes nothing
    /// rather than assuming an empty action set, which would let a completion
    /// race an unfinished local apply.
    #[tokio::test]
    async fn apply_pass_fails_closed_when_pending_actions_cannot_be_read() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let (runtime, cancel) = unlink_runtime(&fixture);
        let item_id = local_item(&fixture, "unreadable.txt").await;
        let entry = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(item_id),
            None,
            None,
            0,
            &SyncIntent::Delete {
                item_id: *item_id.as_uuid(),
            },
        )
        .unwrap();
        let operation = entry.operation_id;
        fixture
            .account
            .record_observed_work(None, entry, None)
            .await
            .unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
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

        // Closing the state worker makes the query fail; the entry must stay
        // exactly where it is instead of being treated as unblocked.
        fixture.state.close().await.unwrap();
        let ctx_cancel = CancellationToken::new();
        let ctx = runtime.round_context(&ctx_cancel);
        runtime.apply_pass(&ctx).await;
        cancel.cancel();
        runtime.disconnect().await.unwrap();
    }

    // ---- G10: pause stops the next upload and HEAD write -----

    /// A recording remote: counts every payload-stage and `HEAD` effect so a
    /// test can prove exactly which external boundaries were reached. Unlike
    /// `HeadOnlyRemote` it never panics on a payload stage. An attached
    /// [`UploadWindow`] observes how many payload uploads run at once.
    struct RecordingRemote {
        head: Option<crate::sync::remote::RemoteHead>,
        head_reads: Arc<std::sync::atomic::AtomicUsize>,
        ingestions: Arc<std::sync::atomic::AtomicUsize>,
        cas_commits: Arc<std::sync::atomic::AtomicUsize>,
        bindings: Arc<std::sync::atomic::AtomicUsize>,
        publishes: Arc<std::sync::atomic::AtomicUsize>,
        upload_window: Option<Arc<UploadWindow>>,
    }

    /// Test window observing how many payload uploads overlap. Every span is
    /// taken inside exactly one `upload_entry` operation (ingestion entry to
    /// payload binding), so `live` can never exceed the number of
    /// `upload_entry` operations running concurrently. Spans are keyed by
    /// upload id, so occupancy survives the separate remote checkpoints.
    ///
    /// Uploads are held at the payload-binding boundary until the window
    /// releases them — that is what makes overlap observable deterministically
    /// instead of by timing. The test releases exactly the uploads it has
    /// observed.
    struct UploadWindow {
        live: std::sync::Mutex<std::collections::BTreeSet<String>>,
        peak: std::sync::atomic::AtomicUsize,
        /// Set when an upload entered while the window was already full.
        overflow: std::sync::atomic::AtomicBool,
        /// Payload upload identities that reached the upload stage.
        started: std::sync::Mutex<Vec<String>>,
        release: Arc<tokio::sync::Semaphore>,
        /// Held release permits: consumed permits never return to the pool,
        /// so a release is exactly one upload allowed to finish.
        held: std::sync::Mutex<Vec<tokio::sync::OwnedSemaphorePermit>>,
    }

    impl UploadWindow {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                live: Default::default(),
                peak: std::sync::atomic::AtomicUsize::new(0),
                overflow: std::sync::atomic::AtomicBool::new(false),
                started: Default::default(),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
                held: Default::default(),
            })
        }

        fn enter(&self, upload: &UploadId) {
            let key = upload.to_string();
            let live = {
                let mut live = self.live.lock().unwrap();
                live.insert(key.clone());
                live.len()
            };
            self.peak.fetch_max(live, Ordering::SeqCst);
            if live > 2 {
                self.overflow.store(true, Ordering::SeqCst);
            }
            self.started.lock().unwrap().push(key);
        }

        fn exit(&self, upload: &UploadId) {
            self.live.lock().unwrap().remove(&upload.to_string());
        }

        /// Holds this upload's stage until the window releases it.
        async fn hold(&self) {
            let permit = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                self.release.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                // Safety valve: a miscounted window must not deadlock the
                // test; the window assertions are what the test trusts.
                _ => return,
            };
            self.held.lock().unwrap().push(permit);
        }

        /// Allows exactly `uploads` held uploads to finish.
        fn release_uploads(&self, uploads: usize) {
            self.release.add_permits(uploads);
        }

        fn started(&self) -> Vec<String> {
            self.started.lock().unwrap().clone()
        }

        fn live_now(&self) -> usize {
            self.live.lock().unwrap().len()
        }

        fn peak(&self) -> usize {
            self.peak.load(Ordering::SeqCst)
        }

        fn overflowed(&self) -> bool {
            self.overflow.load(Ordering::SeqCst)
        }
    }

    /// Waits until the window has observed `count` uploads at the payload
    /// stage. Bounded: a pass that never reaches the count fails the test.
    async fn wait_for_uploads(window: &UploadWindow, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while window.started().len() < count {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "only {} of {count} uploads reached the payload stage",
                window.started().len()
            )
        });
    }

    impl crate::sync::remote::RemoteOps for RecordingRemote {
        type Reader = crate::sync::test_support::UnusedReader;
        type Events = crate::sync::test_support::UnusedEvents;
        type OrdinaryReader = crate::sync::test_support::UnusedOrdinaryRead;

        fn event_source(&self) -> Result<Self::Events, crate::sync::remote::RemoteError> {
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn read_head(
            &self,
            _: &CancellationToken,
        ) -> Result<Option<crate::sync::remote::RemoteHead>, crate::sync::remote::RemoteError>
        {
            self.head_reads.fetch_add(1, Ordering::Relaxed);
            Ok(self.head.clone())
        }

        async fn initialize(
            &self,
            _: hfdrive_publication::coordinator::PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<hfdrive_publication::coordinator::InitOutcome, crate::sync::remote::RemoteError>
        {
            self.publishes.fetch_add(1, Ordering::Relaxed);
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn publish(
            &self,
            _: &crate::sync::remote::RemoteHead,
            _: hfdrive_publication::coordinator::PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<hfdrive_publication::coordinator::PublishResult, crate::sync::remote::RemoteError>
        {
            self.publishes.fetch_add(1, Ordering::Relaxed);
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn resolve_uncertain(
            &self,
            _: &hfdrive_publication::coordinator::PublicationCandidate,
            _: Option<hfdrive_publication::ancestry::AncestryCursor>,
            _: &CancellationToken,
        ) -> Result<
            hfdrive_publication::coordinator::UncertainResolution,
            crate::sync::remote::RemoteError,
        > {
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn find_committed_operation(
            &self,
            _: hfdrive_core::ids::CommitId,
            _: hfdrive_core::ids::OperationId,
            _: &CancellationToken,
        ) -> Result<Option<hfdrive_core::ids::CommitId>, crate::sync::remote::RemoteError> {
            Ok(None)
        }

        async fn read_metadata(
            &self,
            _: hfdrive_publication::MetadataRecord,
            _: &CancellationToken,
        ) -> Result<bytes::Bytes, crate::sync::remote::RemoteError> {
            Err(crate::sync::remote::RemoteError::RemoteContentUnavailable)
        }

        async fn ingest_payload(
            &self,
            snapshot: &hfdrive_core::storage::StableSnapshot,
            _: &CancellationToken,
        ) -> Result<hfdrive_hf::IngestionCheckpoint, crate::sync::remote::RemoteError> {
            self.ingestions.fetch_add(1, Ordering::Relaxed);
            if let Some(window) = &self.upload_window {
                // The span opens at the upload stage's first external
                // boundary and closes at the binding stage below.
                window.enter(&snapshot.upload_id);
            }
            Ok(hfdrive_hf::IngestionCheckpoint {
                target_key: snapshot.path.to_string_lossy().into_owned(),
                xet_file_id: hfdrive_core::storage::XetFileId::new(format!("{:064x}", 7u64))
                    .unwrap(),
                size: snapshot.size,
                sha256: snapshot.sha256,
                sdk_task_id: 1,
            })
        }

        async fn commit_payload_cas(
            &self,
            _: &hfdrive_core::storage::StableSnapshot,
            ingested: &hfdrive_hf::IngestionCheckpoint,
            _: &CancellationToken,
        ) -> Result<hfdrive_hf::CasCommitCheckpoint, crate::sync::remote::RemoteError> {
            self.cas_commits.fetch_add(1, Ordering::Relaxed);
            Ok(hfdrive_hf::CasCommitCheckpoint {
                target_key: ingested.target_key.clone(),
                xet_file_id: ingested.xet_file_id.clone(),
                size: ingested.size,
                sha256: ingested.sha256,
                sdk_task_id: ingested.sdk_task_id,
            })
        }

        async fn bind_payload(
            &self,
            snapshot: &hfdrive_core::storage::StableSnapshot,
            committed: &hfdrive_hf::CasCommitCheckpoint,
            _: &CancellationToken,
        ) -> Result<hfdrive_core::storage::ObjectRef, crate::sync::remote::RemoteError> {
            self.bindings.fetch_add(1, Ordering::Relaxed);
            if let Some(window) = &self.upload_window {
                // The span closes at the upload stage's last boundary. Held
                // until the test releases it: while an upload is held here
                // its `upload_entry` operation cannot finish, so the pass can
                // never dispatch past its bound.
                window.hold().await;
                window.exit(&snapshot.upload_id);
            }
            Ok(hfdrive_core::storage::ObjectRef {
                key: hfdrive_core::storage::PayloadKey::new(snapshot.upload_id),
                sha256: committed.sha256,
                size: committed.size,
                xet_file_id: committed.xet_file_id.clone(),
            })
        }

        async fn open_range(
            &self,
            _: &hfdrive_core::storage::ObjectRef,
            _: hfdrive_core::storage::ByteRange,
            _: &hfdrive_hf::RangeCache,
            _: &CancellationToken,
        ) -> Result<Self::Reader, crate::sync::remote::RemoteError> {
            Err(crate::sync::remote::RemoteError::Transport)
        }

        async fn probe_read(
            &self,
            _: &CancellationToken,
        ) -> Result<(), crate::sync::remote::RemoteError> {
            Ok(())
        }

        async fn probe_write(
            &self,
            _: &CancellationToken,
        ) -> Result<(), crate::sync::remote::RemoteError> {
            Ok(())
        }

        async fn list_ordinary(
            &self,
            _: Option<crate::sync::ordinary_remote::OrdinaryCursor>,
            _: &CancellationToken,
        ) -> Result<crate::sync::ordinary_remote::OrdinaryListing, crate::sync::remote::RemoteError>
        {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }

        async fn observe_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<
            Option<crate::sync::ordinary_remote::OrdinaryObject>,
            crate::sync::remote::RemoteError,
        > {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }

        async fn open_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Self::OrdinaryReader, crate::sync::remote::RemoteError> {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }

        async fn write_ordinary(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: crate::sync::ordinary_remote::OrdinaryGuard,
            _: &hfdrive_core::storage::StableSnapshot,
            _: &CancellationToken,
        ) -> Result<
            crate::sync::ordinary_remote::OrdinaryWriteOutcome,
            crate::sync::remote::RemoteError,
        > {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }

        async fn read_sync_record(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<
            Option<crate::sync::ordinary_remote::SyncRecord>,
            crate::sync::remote::RemoteError,
        > {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }

        async fn write_sync_record(
            &self,
            _: &hfdrive_core::storage::OrdinaryPath,
            _: crate::sync::ordinary_remote::OrdinaryGuard,
            _: bytes::Bytes,
            _: &CancellationToken,
        ) -> Result<
            crate::sync::ordinary_remote::OrdinaryWriteOutcome,
            crate::sync::remote::RemoteError,
        > {
            Err(crate::sync::remote::RemoteError::ReadOnly)
        }
    }

    #[tokio::test]
    async fn controller_reopen_reuses_operation_bound_ready_capture_before_upload() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let scheduler = Arc::new(Scheduler::new(Default::default()));
        let item = local_item(&fixture, "captured.txt").await;
        let operation = OperationId::new();
        let upload = UploadId::new();
        let original = b"original durable capture";
        std::fs::write(fixture.root.join("captured.txt"), original).unwrap();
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
                name: "captured.txt".to_owned(),
                kind: IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-04T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        fixture.account.record_outbox(entry).await.unwrap();
        let snapshot = hfdrive_core::ids::SnapshotId::new();
        let cancel = CancellationToken::new();
        let captured = crate::sync::capture::capture_local_change_journaled(
            &fixture.account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &crate::sync::capture::CaptureRequest {
                connection_id: fixture.connection,
                source: fixture.root.join("captured.txt"),
                staging_dir: fixture.directory.path().join("snapshots"),
                item_id: item,
                operation_id: operation,
                snapshot_id: snapshot,
                upload_id: upload,
                expected: None,
                workspace: fixture.workspace,
            },
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(
            crate::sync::publish::load_journal(&fixture.account, fixture.connection, operation)
                .await
                .unwrap()
                .capture,
            Some(captured.evidence.clone()),
            "identity/USN evidence is durable before the Ready snapshot can be recovered"
        );
        let interrupted = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(interrupted.state, OutboxState::Observed);
        assert_eq!(interrupted.snapshot_id, None);

        // The source changes after the capture journal commits but before the
        // outbox learns SnapshotReady. Reopening must upload the original
        // operation-owned bytes, never recapture this newer source state.
        std::fs::write(
            fixture.root.join("captured.txt"),
            b"changed live source after capture",
        )
        .unwrap();
        let ingestions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let remote = RecordingRemote {
            head: None,
            head_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ingestions: ingestions.clone(),
            cas_commits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            bindings: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            publishes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            upload_window: None,
        };
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            scheduler,
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();
        runtime.upload_pass(&runtime.round_context(&cancel)).await;

        let uploaded = fixture
            .account
            .outbox_entry(fixture.connection, operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(uploaded.state, OutboxState::PayloadReady);
        assert_eq!(uploaded.snapshot_id, Some(snapshot));
        assert_eq!(
            uploaded.object_ref.unwrap().sha256,
            hfdrive_core::storage::Sha256Digest::of(original)
        );
        assert_eq!(ingestions.load(Ordering::Relaxed), 1);
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// Pause cancels the active round's token and is re-checked before every
    /// dispatch, so a pause landing while the bound window of uploads is in
    /// flight stops the queued uploads behind them from ever starting — and
    /// stops the round's `HEAD` write too. In-flight uploads drain.
    #[tokio::test]
    async fn pause_during_the_inflight_uploads_stops_the_queued_uploads_and_head_write() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let ingestions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cas_commits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bindings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let publishes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let head_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let window = UploadWindow::new();
        let remote = RecordingRemote {
            head: None,
            head_reads: head_reads.clone(),
            ingestions: ingestions.clone(),
            cas_commits: cas_commits.clone(),
            bindings: bindings.clone(),
            publishes: publishes.clone(),
            upload_window: Some(window.clone()),
        };
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();

        // Three queued content uploads: two fill the bound window and stay in
        // flight at the payload stage, the third stays queued behind them.
        for name in ["first.txt", "second.txt", "third.txt"] {
            std::fs::write(fixture.root.join(name), b"local bytes").unwrap();
            let item_id = local_item(&fixture, name).await;
            let entry = intent_entry(
                fixture.connection,
                OperationId::new(),
                Some(item_id),
                None,
                None,
                0,
                &SyncIntent::Create {
                    item_id: *item_id.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                    kind: IntentKind::File,
                    content: Some(PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at: "2026-11-17T00:00:00Z".to_owned(),
                    }),
                },
            )
            .unwrap();
            fixture
                .account
                .record_observed_work(None, entry, None)
                .await
                .unwrap();
        }

        // The round runs on its own task: the test controls the interleaving
        // through the held upload window, never through timing.
        // Durable dispatch order (the pass lists in exactly this order): the
        // first two rows are the windowed pair, the last row is queued behind.
        let dispatch_order = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap()
            .into_iter()
            .map(|entry| entry.operation_id)
            .collect::<Vec<_>>();
        assert_eq!(dispatch_order.len(), 3);
        let drive = tokio::spawn({
            let runtime = runtime.clone();
            async move { runtime.drive().await }
        });

        // The two windowed uploads are in flight at the payload stage when
        // the pause lands; the third upload is still queued behind them.
        wait_for_uploads(&window, 2).await;
        assert_eq!(window.live_now(), 2, "the two uploads overlap in flight");
        assert_eq!(
            window.peak(),
            2,
            "the bounded window runs at most two uploads at once"
        );
        runtime.pause();
        window.release_uploads(2);
        drive.await.unwrap();

        // The in-flight uploads drain their durable payload boundary ...
        for operation in &dispatch_order[..2] {
            let entry = fixture
                .account
                .outbox_entry(fixture.connection, *operation)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                entry.state,
                OutboxState::PayloadReady,
                "in-flight work drains: {entry:?}"
            );
        }
        // ... while the queued third upload never starts, and the paused
        // round never reaches the `HEAD` write.
        let third = fixture
            .account
            .outbox_entry(fixture.connection, dispatch_order[2])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            third.state,
            OutboxState::Observed,
            "the queued third upload never started: {third:?}"
        );
        assert!(
            third.object_ref.is_none(),
            "no payload was bound for the paused entry"
        );
        assert!(
            third.candidate_commit.is_none(),
            "no HEAD mutation was staged for the paused entry"
        );
        assert_eq!(
            window.started().len(),
            2,
            "only the two windowed uploads ever ran"
        );
        assert_eq!(
            publishes.load(Ordering::Relaxed),
            0,
            "a paused round never reaches the HEAD write"
        );
        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// The upload pass runs every eligible entry, overlaps at most two
    /// `upload_entry` operations at once, and never touches completed history.
    #[tokio::test]
    async fn upload_pass_bounds_concurrent_uploads_and_excludes_completed_history() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let window = UploadWindow::new();
        let remote = RecordingRemote {
            head: None,
            head_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ingestions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            cas_commits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            bindings: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            publishes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            upload_window: Some(window.clone()),
        };
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        runtime.resume();

        // Three eligible content entries in durable creation order.
        let mut operations = Vec::new();
        let mut eligible_uploads = Vec::new();
        for name in ["one.txt", "two.txt", "three.txt"] {
            std::fs::write(fixture.root.join(name), b"local bytes").unwrap();
            let item_id = local_item(&fixture, name).await;
            let pending = PendingContent {
                upload_id: *UploadId::new().as_uuid(),
                version_id: *VersionId::new().as_uuid(),
                modified_at: "2026-11-17T00:00:00Z".to_owned(),
            };
            eligible_uploads.push(pending.upload_id.to_string());
            let entry = intent_entry(
                fixture.connection,
                OperationId::new(),
                Some(item_id),
                None,
                None,
                0,
                &SyncIntent::Create {
                    item_id: *item_id.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                    kind: IntentKind::File,
                    content: Some(pending),
                },
            )
            .unwrap();
            let operation = entry.operation_id;
            fixture
                .account
                .record_observed_work(None, entry, None)
                .await
                .unwrap();
            operations.push(operation);
        }

        // One completed history entry with the same eligible shape: a pass
        // that scanned history would try to upload it too.
        let history_item = local_item(&fixture, "history.txt").await;
        let history_entry = intent_entry(
            fixture.connection,
            OperationId::new(),
            Some(history_item),
            None,
            None,
            0,
            &SyncIntent::Create {
                item_id: *history_item.as_uuid(),
                parent_id: *fixture.root_item.as_uuid(),
                name: "history.txt".to_owned(),
                kind: IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-11-17T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        let history_operation = history_entry.operation_id;
        fixture
            .account
            .record_observed_work(None, history_entry, None)
            .await
            .unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::Published,
            hfdrive_state::OutboxTransition::LocalApplyPending,
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, history_operation, transition)
                .await
                .unwrap();
        }
        fixture
            .account
            .complete_outbox(fixture.connection, history_operation)
            .await
            .unwrap();

        // The pass's own listing sees only the three eligible rows; the
        // completed row stays durable history.
        let active = fixture
            .account
            .list_active_outbox(fixture.connection, u32::MAX)
            .await
            .unwrap();
        assert_eq!(
            active.len(),
            3,
            "completed history is excluded from the active listing"
        );
        assert_eq!(
            fixture
                .account
                .list_outbox(fixture.connection, None, u32::MAX)
                .await
                .unwrap()
                .len(),
            4,
            "completed history is retained durably"
        );

        let pass = tokio::spawn({
            let runtime = runtime.clone();
            async move {
                let ctx_cancel = CancellationToken::new();
                let ctx = runtime.round_context(&ctx_cancel);
                runtime.upload_pass(&ctx).await;
            }
        });

        // Two uploads overlap at the payload stage; the pass must not start a
        // third while its window is full.
        wait_for_uploads(&window, 2).await;
        assert_eq!(
            window.live_now(),
            2,
            "the first two eligible entries overlap"
        );
        assert_eq!(
            window.peak(),
            2,
            "the bounded window runs at most two uploads at once"
        );
        assert!(
            !window.overflowed(),
            "no third upload ever overlapped the window"
        );
        assert_eq!(
            window.started().len(),
            2,
            "a third upload must not start while two upload_entry operations are in flight"
        );
        window.release_uploads(2);

        // The pair drains and the last eligible entry runs on its own.
        wait_for_uploads(&window, 3).await;
        assert_eq!(
            window.peak(),
            2,
            "the third upload starts only after a slot frees"
        );
        window.release_uploads(1);
        pass.await.unwrap();

        // All eligible entries ran exactly once; history ran never.
        let mut ran = window.started();
        ran.sort();
        let mut expected = eligible_uploads;
        expected.sort();
        assert_eq!(
            ran, expected,
            "every eligible entry ran exactly once and history ran never"
        );
        for operation in &operations {
            let entry = fixture
                .account
                .outbox_entry(fixture.connection, *operation)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                entry.state,
                OutboxState::PayloadReady,
                "every eligible entry reached its durable payload boundary: {entry:?}"
            );
        }
        let history = fixture
            .account
            .outbox_entry(fixture.connection, history_operation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            history.state,
            OutboxState::Complete,
            "completed history stays completed"
        );
        assert!(
            history.object_ref.is_none(),
            "completed history is never uploaded"
        );

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }
    #[tokio::test]
    async fn two_connections_share_upload_admission_and_cancel_queued_dispatches() {
        let first = crate::sync::test_support::connection_fixture().await;
        let second = crate::sync::test_support::connection_fixture().await;
        let scheduler = Arc::new(Scheduler::new(Default::default()));
        let window = UploadWindow::new();
        let mut runtimes = Vec::new();
        let mut operations = Vec::new();
        for fixture in [&first, &second] {
            let remote = RecordingRemote {
                head: None,
                head_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                ingestions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                cas_commits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                bindings: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                publishes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                upload_window: Some(window.clone()),
            };
            let (_notifications, receiver) = mpsc::channel(1);
            let runtime = ConnectionRuntime::start(
                ConnectionConfig {
                    connection_id: fixture.connection,
                    workspace: fixture.workspace,
                    root_item_id: fixture.root_item,
                    device_id: DeviceId::new(),
                    root: fixture.root.clone(),
                    staging_dir: fixture.directory.path().join("snapshots"),
                    recovery_dir: fixture.directory.path().join("recovery"),
                    mode: hfdrive_state::ConnectionMode::Writable,
                    start_paused: true,
                },
                fixture.account.clone(),
                remote,
                scheduler.clone(),
                Arc::new(crate::sync::activity::ActivityRegistry::new()),
                CancellationToken::new(),
                receiver,
            );
            runtime.resume();
            let mut queued = Vec::new();
            for name in ["one.txt", "two.txt"] {
                std::fs::write(fixture.root.join(name), b"local bytes").unwrap();
                let item = local_item(fixture, name).await;
                let entry = intent_entry(
                    fixture.connection,
                    OperationId::new(),
                    Some(item),
                    None,
                    None,
                    0,
                    &SyncIntent::Content {
                        item_id: *item.as_uuid(),
                        content: PendingContent {
                            upload_id: *UploadId::new().as_uuid(),
                            version_id: *VersionId::new().as_uuid(),
                            modified_at: "2026-11-17T00:00:00Z".to_owned(),
                        },
                    },
                )
                .unwrap();
                queued.push(entry.operation_id);
                fixture
                    .account
                    .record_observed_work(None, entry, None)
                    .await
                    .unwrap();
            }
            operations.push(queued);
            runtimes.push(runtime);
        }
        let first_pass = tokio::spawn({
            let runtime = runtimes[0].clone();
            async move {
                let cancel = CancellationToken::new();
                runtime.upload_pass(&runtime.round_context(&cancel)).await;
            }
        });
        wait_for_uploads(&window, 2).await;
        assert_eq!(scheduler.stats().upload_active, 2);
        let queued_cancel = CancellationToken::new();
        let second_pass = tokio::spawn({
            let runtime = runtimes[1].clone();
            let cancel = queued_cancel.clone();
            async move { runtime.upload_pass(&runtime.round_context(&cancel)).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while scheduler.stats().queued_by_class.iter().sum::<usize>() < 2 {
                assert_eq!(
                    window.started().len(),
                    2,
                    "the second connection bypassed global admission"
                );
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        queued_cancel.cancel();
        second_pass.await.unwrap();
        assert_eq!(
            window.started().len(),
            2,
            "cancelled waiters never dispatch"
        );
        assert_eq!(
            window.live_now(),
            2,
            "the first connection keeps overlapping"
        );
        for operation in &operations[1] {
            assert_eq!(
                second
                    .account
                    .outbox_entry(second.connection, *operation)
                    .await
                    .unwrap()
                    .unwrap()
                    .state,
                OutboxState::Observed
            );
        }

        // A fresh pass queues behind the same global slots, then proceeds
        // once the first drive drains; both drives eventually bind payloads.
        let second_pass = tokio::spawn({
            let runtime = runtimes[1].clone();
            async move {
                let cancel = CancellationToken::new();
                runtime.upload_pass(&runtime.round_context(&cancel)).await;
            }
        });
        window.release_uploads(2);
        first_pass.await.unwrap();
        wait_for_uploads(&window, 4).await;
        assert_eq!(scheduler.stats().upload_active, 2);
        assert_eq!(window.peak(), 2);
        assert!(!window.overflowed());
        window.release_uploads(2);
        second_pass.await.unwrap();
        assert_eq!(scheduler.stats().upload_active, 0);
        for (fixture, queued) in [&first, &second].into_iter().zip(&operations) {
            for operation in queued {
                assert_eq!(
                    fixture
                        .account
                        .outbox_entry(fixture.connection, *operation)
                        .await
                        .unwrap()
                        .unwrap()
                        .state,
                    OutboxState::PayloadReady
                );
            }
        }
        for runtime in runtimes {
            runtime.disconnect().await.unwrap();
        }
        first.state.close().await.unwrap();
        second.state.close().await.unwrap();
    }
    #[test]
    fn upload_pass_eligibility_excludes_retry_parked_entries() {
        let item = ItemId::new();
        let mut entry = intent_entry(
            ConnectionId::new(),
            OperationId::new(),
            Some(item),
            None,
            None,
            0,
            &SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *ItemId::new().as_uuid(),
                name: "capture.bin".to_owned(),
                kind: IntentKind::File,
                content: Some(PendingContent {
                    upload_id: *UploadId::new().as_uuid(),
                    version_id: *VersionId::new().as_uuid(),
                    modified_at: "2026-12-10T00:00:00Z".to_owned(),
                }),
            },
        )
        .unwrap();
        let now = now_ms();
        assert!(upload_pass_eligible(&entry, now));

        entry.retry_class = hfdrive_state::RetryClass::Backoff;
        entry.next_attempt_at_ms = Some(now + 60_000);
        assert!(
            !upload_pass_eligible(&entry, now),
            "a backoff wait is not recaptured"
        );
        assert!(
            upload_pass_eligible(&entry, now + 60_000),
            "the same entry becomes eligible at its deadline"
        );

        entry.retry_class = hfdrive_state::RetryClass::NeedsUser;
        entry.next_attempt_at_ms = None;
        assert!(
            !upload_pass_eligible(&entry, now),
            "a user-actionable failure is not recaptured"
        );
        entry.retry_class = hfdrive_state::RetryClass::NeedsAuth;
        assert!(
            !upload_pass_eligible(&entry, now),
            "an auth-parked entry is not recaptured"
        );
    }

    #[tokio::test]
    async fn upload_pass_does_not_recapture_retry_parked_entries() {
        use crate::sync::test_support::connection_fixture;
        let fixture = connection_fixture().await;
        let remote = RecordingRemote {
            head: None,
            head_reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ingestions: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            cas_commits: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            bindings: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            publishes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            upload_window: None,
        };
        let cancel = CancellationToken::new();
        let (_notifications, receiver) = mpsc::channel(1);
        let runtime = ConnectionRuntime::start(
            ConnectionConfig {
                connection_id: fixture.connection,
                workspace: fixture.workspace,
                root_item_id: fixture.root_item,
                device_id: DeviceId::new(),
                root: fixture.root.clone(),
                staging_dir: fixture.directory.path().join("snapshots"),
                recovery_dir: fixture.directory.path().join("recovery"),
                mode: hfdrive_state::ConnectionMode::Writable,
                start_paused: true,
            },
            fixture.account.clone(),
            remote,
            Arc::new(Scheduler::new(Default::default())),
            Arc::new(crate::sync::activity::ActivityRegistry::new()),
            cancel.clone(),
            receiver,
        );
        // Clear the in-memory pause without requesting a driver round: this
        // test drives the upload pass directly.
        runtime.paused.send_replace(false);

        let mut operations = Vec::new();
        for name in ["eligible.txt", "backoff.txt", "needs-user.txt"] {
            std::fs::write(fixture.root.join(name), b"local bytes").unwrap();
            let item_id = local_item(&fixture, name).await;
            let entry = intent_entry(
                fixture.connection,
                OperationId::new(),
                Some(item_id),
                None,
                None,
                0,
                &SyncIntent::Create {
                    item_id: *item_id.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                    kind: IntentKind::File,
                    content: Some(PendingContent {
                        upload_id: *UploadId::new().as_uuid(),
                        version_id: *VersionId::new().as_uuid(),
                        modified_at: "2026-12-10T00:00:00Z".to_owned(),
                    }),
                },
            )
            .unwrap();
            operations.push(entry.operation_id);
            fixture
                .account
                .record_observed_work(None, entry, None)
                .await
                .unwrap();
        }
        let retry_at = now_ms() + 60_000;
        fixture
            .account
            .schedule_outbox_retry(
                fixture.connection,
                operations[1],
                hfdrive_state::RetryClass::Backoff,
                Some(retry_at),
            )
            .await
            .unwrap();
        fixture
            .account
            .schedule_outbox_retry(
                fixture.connection,
                operations[2],
                hfdrive_state::RetryClass::NeedsUser,
                None,
            )
            .await
            .unwrap();

        let ctx_cancel = CancellationToken::new();
        let ctx = runtime.round_context(&ctx_cancel);
        runtime.upload_pass(&ctx).await;

        let eligible = fixture
            .account
            .outbox_entry(fixture.connection, operations[0])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(eligible.state, OutboxState::PayloadReady);
        for index in [1, 2] {
            let entry = fixture
                .account
                .outbox_entry(fixture.connection, operations[index])
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                entry.state,
                OutboxState::Observed,
                "a retry-parked entry is not recaptured"
            );
            assert!(entry.snapshot_id.is_none());
        }
        let backoff = fixture
            .account
            .outbox_entry(fixture.connection, operations[1])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(backoff.retry_class, hfdrive_state::RetryClass::Backoff);
        assert_eq!(backoff.next_attempt_at_ms, Some(retry_at));
        let needs_user = fixture
            .account
            .outbox_entry(fixture.connection, operations[2])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(needs_user.retry_class, hfdrive_state::RetryClass::NeedsUser);
        assert_eq!(needs_user.next_attempt_at_ms, None);

        cancel.cancel();
        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }

    /// `retry_now` drops every parked retry timer whatever durable state its
    /// entry holds: the `PublishUnknown` transition carries the clearing out
    /// of `MetadataReady`, and every other state — which no such edge can
    /// carry — falls back to the state-independent clear. Nothing is left
    /// parked and no fallback ever advances a state.
    #[tokio::test]
    async fn retry_now_clears_parked_timers_in_every_outbox_state() {
        use crate::sync::test_support::{TestConnection, connection_fixture};

        /// Records one fresh observed intent for a new local item.
        async fn record_created(fixture: &TestConnection, operation: OperationId, name: &str) {
            let item = ItemId::new();
            let entry = intent_entry(
                fixture.connection,
                operation,
                Some(item),
                None,
                None,
                0,
                &SyncIntent::Create {
                    item_id: *item.as_uuid(),
                    parent_id: *fixture.root_item.as_uuid(),
                    name: name.to_owned(),
                    kind: IntentKind::File,
                    content: None,
                },
            )
            .unwrap();
            fixture.account.record_outbox(entry).await.unwrap();
        }

        let fixture = connection_fixture().await;
        let (runtime, _cancel) = unlink_runtime(&fixture);
        let parked_at = now_ms() + 60_000;

        // A capture/upload failure parked before any legal state transition
        // exists: `Observed` has no `PublishUnknown` edge, so only the
        // state-independent clear can drop its timer.
        let observed_op = OperationId::new();
        record_created(&fixture, observed_op, "observed.bin").await;
        fixture
            .account
            .schedule_outbox_retry(
                fixture.connection,
                observed_op,
                hfdrive_state::RetryClass::Backoff,
                Some(parked_at),
            )
            .await
            .unwrap();

        // A parked publication in `MetadataReady`: the `PublishUnknown`
        // transition carries its clearing and re-parks it unresolved.
        let ready_op = OperationId::new();
        record_created(&fixture, ready_op, "ready.bin").await;
        fixture
            .account
            .transition_outbox(
                fixture.connection,
                ready_op,
                hfdrive_state::OutboxTransition::MetadataReady {
                    candidate_commit: hfdrive_core::ids::CommitId::new(),
                    candidate_head_json: serde_json::json!({"generation": "g1"}),
                    expected_etag: "\"fixture\"".to_owned(),
                },
            )
            .await
            .unwrap();
        fixture
            .account
            .schedule_outbox_retry(
                fixture.connection,
                ready_op,
                hfdrive_state::RetryClass::Backoff,
                Some(parked_at),
            )
            .await
            .unwrap();

        // An already-parked uncertain publication: no further
        // `PublishUnknown` edge exists, so only the fallback clear drops its
        // timer.
        let unknown_op = OperationId::new();
        record_created(&fixture, unknown_op, "unknown.bin").await;
        for transition in [
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: hfdrive_core::ids::CommitId::new(),
                candidate_head_json: serde_json::json!({"generation": "g2"}),
                expected_etag: "\"fixture\"".to_owned(),
            },
            hfdrive_state::OutboxTransition::PublishUnknown {
                retry_class: hfdrive_state::RetryClass::Backoff,
                next_attempt_at_ms: Some(parked_at),
            },
        ] {
            fixture
                .account
                .transition_outbox(fixture.connection, unknown_op, transition)
                .await
                .unwrap();
        }

        runtime.retry_now().await.unwrap();

        for operation in [observed_op, ready_op, unknown_op] {
            let entry = fixture
                .account
                .outbox_entry(fixture.connection, operation)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(entry.retry_class, hfdrive_state::RetryClass::None);
            assert_eq!(entry.next_attempt_at_ms, None);
        }
        let observed = fixture
            .account
            .outbox_entry(fixture.connection, observed_op)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            observed.state,
            OutboxState::Observed,
            "the fallback clear never advances a state"
        );
        let ready = fixture
            .account
            .outbox_entry(fixture.connection, ready_op)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ready.state,
            OutboxState::PublishUnknown,
            "the transition re-parks the publication unresolved"
        );
        let unknown = fixture
            .account
            .outbox_entry(fixture.connection, unknown_op)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            unknown.state,
            OutboxState::PublishUnknown,
            "the fallback clear never advances a state"
        );

        runtime.disconnect().await.unwrap();
        fixture.state.close().await.unwrap();
    }
}
