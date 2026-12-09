//! Bounded local observation: watcher events, USN catch-up, complete scans,
//! provider-echo suppression and deadline-driven 750 ms coalescing.
//!
//! Invariants enforced here:
//!
//! * **No remote echo.** Every provider-produced local change (placeholder
//!   create/update/rename/delete) is journaled in the local-action journal
//!   before it is applied. An observation that matches a journal action's
//!   expected/new facts is absorbed as bookkeeping and never becomes a local
//!   edit intent, so remote application can never turn into an upload echo.
//! * **Deletion evidence is earned.** A disappearance becomes a deletion
//!   intent only when a fully completed, non-invalidated scan observed the
//!   absence. Watcher overflow, USN reset/wrap, denied directories, budget
//!   exhaustion and access failures void deletion inference until a fresh
//!   completed scan; none of them ever creates a tombstone.
//! * **Generations are never discarded.** Each local save bumps the durable
//!   per-item generation immediately; coalescing merges only the *work*, so
//!   superseded uploads cannot clear newer edits.
//! * **Exclusions are observed, not published.** Items in an excluded
//!   selective-sync subtree are bookkept and never captured or uploaded.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use hfdrive_core::ids::{ActionId, ItemId, OperationId};
use hfdrive_core::names::collision_key;
use hfdrive_state::{
    AccountStore, ItemKind, LocalAction, LocalActionState, OutboxState, ScanState,
};
use hfdrive_windows::filesystem::volume::FileState;
use hfdrive_windows::filesystem::{
    MetadataEntry, ScanBudget, ScanReport, WatchAction, WatchEvent, scan_metadata,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::sync::outbox::display_timestamp;

/// Per-path quiet period before intent creation: a path is observed only
/// after its last event plus this window, so continuous writes postpone only
/// their own path. Generations are persisted at observation time; only the
/// work is merged.
pub const COALESCE_WINDOW: std::time::Duration = std::time::Duration::from_millis(750);

/// Periodic metadata reconciliation interval.
pub const SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// One normalized watcher observation before classification.
#[derive(Debug, Clone)]
pub struct RawObservation {
    /// Path relative to the sync root, component-wise.
    pub relative_path: PathBuf,
    pub action: WatchAction,
}

/// The classified outcome of one observed fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Classification {
    /// Provider-applied change absorbed from the action journal. Refresh
    /// bookkeeping only; never a local write.
    Echo { item_id: ItemId },
    /// Inside an excluded selective-sync subtree: bookkeeping only.
    Excluded,
    /// Clean presence after inclusion: restore deletion evidence without
    /// creating a local edit or clearing a newer generation.
    Materialized {
        item_id: ItemId,
        observed_usn: Option<u64>,
    },
    /// A brand-new local item (file or directory).
    Created {
        item_id: ItemId,
        is_directory: bool,
        state: FileState,
        /// Set when this creation is the plain occupant of an interrupted
        /// journaled `CreatePlaceholder` target: its Create must commit under
        /// that action's operation, so the requeued intent path adopts the
        /// recorded replacement instead of minting a second identity.
        replaces: Option<ActionId>,
    },
    /// New content generation for a known item (also covers atomic
    /// replacement at the same path).
    ContentChanged { item_id: ItemId, state: FileState },
    /// Rename/move of a known item recognized by stable file identity.
    Moved { item_id: ItemId, state: FileState },
    /// A disappearance. Only turned into a deletion intent when scan
    /// evidence allows; otherwise parked as pending work.
    Removed { item_id: ItemId },
    /// A path disappeared without traceable identity; needs a completed scan.
    UntrackedRemoval,
    /// Overflow/reset/denied scan: deletion evidence is void until rescan.
    RescanRequired,
    /// Noise (unrelated files, partial state, unsupported entries).
    Ignored,
}

fn clean_presence_classification(
    item_id: ItemId,
    observation: Option<&hfdrive_state::LocalObservation>,
    observed_usn: Option<u64>,
    in_sync: bool,
) -> Option<Classification> {
    let usn_matches = observed_usn.is_some()
        && observation.is_some_and(|observation| observation.observed_usn == observed_usn);
    if !in_sync && !usn_matches {
        return None;
    }
    Some(
        if observation.is_some_and(|observation| observation.generation == 0 && !observation.dirty)
        {
            Classification::Materialized {
                item_id,
                observed_usn,
            }
        } else {
            Classification::Ignored
        },
    )
}

// ---------------------------------------------------------------------------
// Pure classification helpers (deterministically tested)
// ---------------------------------------------------------------------------

/// True when the item and path belong to an executing or completed provider
/// action. Pending intermediate recovery needs a separate same-object proof.
pub fn echo_matches(action: &LocalAction, item_id: ItemId, relative_path: &Path) -> bool {
    if action.item_id != Some(item_id) {
        return false;
    }
    if !matches!(
        action.state,
        LocalActionState::InProgress | LocalActionState::Applied
    ) {
        return false;
    }
    let path_matches = [action.source_path.as_ref(), action.target_path.as_ref()]
        .into_iter()
        .flatten()
        .any(|path| path == relative_path);
    path_matches
        || crate::sync::apply::case_rename_intermediate(action)
            .is_some_and(|path| path == relative_path)
}

/// True when a disappearance may become a deletion intent.
pub fn deletion_evidence(scan: &Option<ScanState>) -> bool {
    scan.as_ref().is_some_and(ScanState::may_infer_deletion)
}

/// One coalesced local change ready for intent creation.
#[derive(Debug, Clone)]
pub struct CoalescedChange {
    pub fact: Classification,
    /// The durable generation observed at coalescing time (the newest bump).
    pub observed_generation: u64,
    /// Display timestamp from the observed state, when content changed.
    pub modified_at: Option<String>,
}

/// Per-item coalescing buffer. Saves within the window merge into one change
/// carrying the newest generation; the window never resets the durable
/// generation counter.
#[derive(Default)]
pub struct Coalescer {
    pending: HashMap<ItemId, (CoalescedChange, std::time::Instant)>,
}

impl Coalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one classified change. Older pending work for the item is
    /// replaced (merged) but the newest generation always wins.
    pub fn push(&mut self, item_id: ItemId, change: CoalescedChange) {
        let now = std::time::Instant::now();
        match self.pending.get_mut(&item_id) {
            Some((existing, at)) => {
                if change.observed_generation >= existing.observed_generation {
                    // The newest classification supersedes older work for the
                    // same item; a Move supersedes ContentChanged and vice
                    // versa only when both describe the same item.
                    *existing = change;
                }
                *at = now;
            }
            None => {
                self.pending.insert(item_id, (change, now));
            }
        }
    }

    /// Drains changes whose window elapsed. `now` is injected for tests.
    pub fn drain_ready(&mut self, now: std::time::Instant) -> Vec<(ItemId, CoalescedChange)> {
        let mut ready = Vec::new();
        self.pending.retain(|item_id, (change, at)| {
            if now.duration_since(*at) >= COALESCE_WINDOW {
                ready.push((*item_id, change.clone()));
                false
            } else {
                true
            }
        });
        ready
    }

    /// Drains everything unconditionally (shutdown/pause), oldest first.
    pub fn drain_all(&mut self) -> Vec<(ItemId, CoalescedChange)> {
        let mut all: Vec<_> = self
            .pending
            .drain()
            .map(|(item, (change, at))| (at, item, change))
            .collect();
        all.sort_by_key(|(at, _, _)| *at);
        all.into_iter()
            .map(|(_, item, change)| (item, change))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Path/name helpers
// ---------------------------------------------------------------------------

/// Splits a relative path into validated final components. Invalid or
/// unsupported names stop the walk: nothing outside the managed namespace is
/// ever interpreted as an item.
pub fn split_components(relative: &Path) -> Option<Vec<String>> {
    let mut components = Vec::new();
    for component in relative.components() {
        let name = component.as_os_str().to_str()?;
        if hfdrive_windows::filesystem::names::validate_component(name).is_err() {
            return None;
        }
        components.push(name.to_owned());
    }
    Some(components)
}

/// Case-insensitive name identity for registry resolution.
pub fn names_equivalent(a: &str, b: &str) -> bool {
    collision_key(a) == collision_key(b)
        || hfdrive_windows::filesystem::names::windows_case_equivalent(a, b)
}

// ---------------------------------------------------------------------------
// Echo table (coverage until the queued path notification is observed)
// ---------------------------------------------------------------------------

/// Applied provider paths and their post-apply metadata. Coverage lasts until
/// a watcher/CFAPI notification, not a wall-clock timeout: scans classify
/// without consuming it. Consuming one path leaves the other paths covered.
#[derive(Default)]
pub struct EchoTable {
    applied: HashMap<PathBuf, (ItemId, crate::sync::apply::Probe)>,
}

impl EchoTable {
    pub fn note_applied(&mut self, action: &LocalAction, root: &Path) {
        // PreserveDirty only reads the source; it creates no watcher echo.
        if action.kind == hfdrive_state::LocalActionKind::Other {
            return;
        }
        let Some(item_id) = action.item_id else {
            return;
        };
        for path in [action.source_path.as_ref(), action.target_path.as_ref()]
            .into_iter()
            .flatten()
        {
            self.note_path(item_id, path, root);
        }
        if let Some(intermediate) = crate::sync::apply::case_rename_intermediate(action) {
            self.note_path(item_id, &intermediate, root);
        }
    }

    fn note_path(&mut self, item_id: ItemId, path: &Path, root: &Path) {
        let facts = crate::sync::apply::probe(&root.join(path));
        // A locked/unreadable path is not proof of absence or of our result.
        if facts != crate::sync::apply::Probe::Unreadable {
            self.applied.insert(path.to_path_buf(), (item_id, facts));
        }
    }

    fn matching_item(&self, path: &Path, facts: &crate::sync::apply::Probe) -> Option<ItemId> {
        self.applied
            .get(path)
            .and_then(|(item_id, applied)| (applied == facts).then_some(*item_id))
    }

    /// True while any path of the item's provider-applied action is unconsumed.
    pub fn in_window(&self, item_id: ItemId) -> bool {
        self.applied.values().any(|(item, _)| *item == item_id)
    }

    /// Consume only this notification's path after classification, never a scan.
    pub fn forget(&mut self, relative_path: &Path) {
        self.applied.remove(relative_path);
    }
}

// ---------------------------------------------------------------------------
// Scan driver
// ---------------------------------------------------------------------------

/// One complete metadata enumeration pass. Synchronous core, driven through
/// `spawn_blocking` by the observer. Entries are collected (bounded by the
/// scan budget) and reconciled asynchronously afterwards.
pub fn enumerate_metadata(
    root: &Path,
    cancel: &AtomicBool,
) -> Result<(Vec<MetadataEntry>, ScanReport), hfdrive_windows::filesystem::FsError> {
    let mut entries = Vec::new();
    let budget = ScanBudget::default();
    let report = scan_metadata(root, &budget, cancel, &mut |entry| {
        entries.push(entry.clone());
        if entries.len() > budget.max_entries {
            hfdrive_windows::filesystem::VisitFlow::Stop
        } else {
            hfdrive_windows::filesystem::VisitFlow::Continue
        }
    })?;
    Ok((entries, report))
}

/// The evidence rules around one scan outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// The scan completed; disappearance may now be inferred until the next
    /// invalidation.
    Complete {
        entries: usize,
        usn_cursor: Option<i64>,
    },
    /// The scan did not complete (denied directories, budget, cancellation):
    /// deletion evidence remains void.
    Incomplete { entries: usize },
}

/// Classifies a scan report into durable evidence.
pub fn scan_outcome(report: &ScanReport) -> ScanOutcome {
    if report.complete && !report.overflow {
        ScanOutcome::Complete {
            entries: report.entries,
            usn_cursor: None,
        }
    } else {
        ScanOutcome::Incomplete {
            entries: report.entries,
        }
    }
}

// ---------------------------------------------------------------------------
// The observation engine
// ---------------------------------------------------------------------------

/// Configuration for the per-connection observer.
pub struct ObserverConfig {
    pub root: PathBuf,
    pub coalesce: std::time::Duration,
}

/// Batches of raw local observations delivered to the connection controller,
/// which classifies them against durable state before intent creation.
#[derive(Debug)]
pub struct ObservationBatch {
    pub observations: Vec<RawObservation>,
    /// Set when the underlying watcher lost data (overflow) and a full
    /// rescan must run before any deletion inference.
    pub rescan_required: bool,
}

/// Runs the watcher and the debounce loop. Classification needs connection
/// state, so raw facts are coalesced by relative name and handed to the
/// controller's [`classify_observation`] once the window elapses.
pub struct LocalObserver {
    watcher: Option<hfdrive_windows::filesystem::DirectoryWatcher>,
    cancel: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

#[derive(Debug)]
struct PendingRaw {
    observation: RawObservation,
    at: std::time::Instant,
}

/// Deadline-driven per-path debounce bookkeeping. Each observed path is due
/// `quiet` after its most recent event, so a continuously written file
/// postpones only its own deadline while unrelated paths keep their original
/// windows. Ready entries drain in observation order, the order in which each
/// path's final event arrived.
///
/// Times are injected so tests can drive the schedule deterministically;
/// the runtime pairs this with one [`tokio::time::Sleep`] pinned to the
/// earliest deadline instead of a fixed polling tick.
#[derive(Debug)]
pub struct PathDebounce {
    quiet: std::time::Duration,
    /// Keyed by the caller's normalized key; drain order is established by
    /// sorting on each entry's last-event time, never by map order.
    pending: HashMap<String, PendingRaw>,
}

impl PathDebounce {
    pub fn new(quiet: std::time::Duration) -> Self {
        Self {
            quiet,
            pending: HashMap::new(),
        }
    }

    /// Records one event for `key`, moving that path's deadline to
    /// `at + quiet`. A later event for the same path replaces the earlier
    /// fact (the classification reads live state) but never merges facts for
    /// different paths.
    pub fn record(&mut self, key: String, observation: RawObservation, at: std::time::Instant) {
        self.pending.insert(key, PendingRaw { observation, at });
    }

    /// The earliest pending deadline, if any. The runtime sleeps until
    /// exactly this instant and drains there, so a ready entry never waits
    /// for a fixed tick boundary.
    pub fn next_deadline(&self) -> Option<std::time::Instant> {
        self.pending
            .values()
            .map(|entry| entry.at + self.quiet)
            .min()
    }

    /// Drains every path whose deadline elapsed by `now`, in observation
    /// order (by each path's most recent event; equal instants break ties by
    /// key so the order is fully deterministic).
    pub fn drain_due(&mut self, now: std::time::Instant) -> Vec<RawObservation> {
        let mut keys = Vec::new();
        for (key, entry) in &self.pending {
            if now >= entry.at + self.quiet {
                keys.push(key.clone());
            }
        }
        keys.sort_by(|a, b| {
            self.pending[a]
                .at
                .cmp(&self.pending[b].at)
                .then_with(|| a.cmp(b))
        });
        keys.into_iter()
            .map(|key| {
                self.pending
                    .remove(&key)
                    .expect("key collected from pending")
                    .observation
            })
            .collect()
    }

    /// Drains everything unconditionally (shutdown/overflow flush), oldest
    /// first.
    pub fn drain_all(&mut self) -> Vec<RawObservation> {
        let mut entries: Vec<_> = self.pending.drain().collect();
        entries.sort_by(|(a_key, a), (b_key, b)| a.at.cmp(&b.at).then_with(|| a_key.cmp(b_key)));
        entries
            .into_iter()
            .map(|(_, entry)| entry.observation)
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

impl LocalObserver {
    /// Starts the directory watcher and the debounce loop.
    pub async fn start(
        config: ObserverConfig,
        cancel: CancellationToken,
        events: mpsc::Sender<ObservationBatch>,
    ) -> Result<Self, hfdrive_windows::filesystem::FsError> {
        let (watch_tx, mut watch_rx) = mpsc::channel::<WatchEvent>(1024);
        let root = config.root.clone();
        let watcher = tokio::task::spawn_blocking(move || {
            hfdrive_windows::filesystem::DirectoryWatcher::start(&root, watch_tx)
        })
        .await
        .map_err(|error| {
            hfdrive_windows::filesystem::FsError::Io(std::io::Error::other(error))
        })??;
        let loop_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            // Keyed by lowercase spelling so case-only renames stay visible
            // as distinct facts while exact repeats merge. Each path debounces
            // on its own deadline; the loop sleeps only until the earliest one
            // and wakes immediately whenever a new event moves a deadline.
            let mut pending = PathDebounce::new(config.coalesce);
            let mut overflowed = false;
            loop {
                let deadline = pending.next_deadline();
                tokio::select! {
                    _ = loop_cancel.cancelled() => break,
                    event = watch_rx.recv() => {
                        let Some(event) = event else { break; };
                        match event.action {
                            WatchAction::Overflow => {
                                overflowed = true;
                                let _ = events
                                    .send(ObservationBatch {
                                        observations: pending.drain_all(),
                                        rescan_required: true,
                                    })
                                    .await;
                            }
                            _ => {
                                let Some(name) = event.name else { continue; };
                                let key = name.to_lowercase();
                                pending.record(
                                    key,
                                    RawObservation {
                                        relative_path: PathBuf::from(&name),
                                        action: event.action,
                                    },
                                    std::time::Instant::now(),
                                );
                            }
                        }
                    }
                    _ = async {
                        match deadline {
                            Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        let now = std::time::Instant::now();
                        let ready = pending.drain_due(now);
                        let rescan_required = std::mem::take(&mut overflowed);
                        if !ready.is_empty() || rescan_required {
                            let _ = events
                                .send(ObservationBatch {
                                    observations: ready,
                                    rescan_required,
                                })
                                .await;
                        }
                    }
                }
            }
        });
        Ok(Self {
            watcher: Some(watcher),
            cancel,
            task: Some(task),
        })
    }

    pub fn is_running(&self) -> bool {
        self.task.as_ref().is_some_and(|task| !task.is_finished())
    }

    pub fn begin_scan(&self) {
        if let Some(watcher) = &self.watcher {
            watcher.clear_overflowed();
        }
    }

    pub fn overflowed(&self) -> bool {
        self.watcher
            .as_ref()
            .is_none_or(|watcher| watcher.overflowed())
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(mut watcher) = self.watcher.take() {
            let _ = tokio::task::spawn_blocking(move || watcher.shutdown()).await;
        }
    }
}

impl Drop for LocalObserver {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(mut watcher) = self.watcher.take() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn_blocking(move || watcher.shutdown());
            } else {
                watcher.shutdown();
            }
        }
    }
}

/// Classifies one watcher observation against the connection's item registry
/// and local-action journal. This is the single funnel every local change
/// passes through before an intent may exist.
// Public boundary shared with `publish.rs`: keep root, registry and observation
// evidence explicit at this call boundary.
#[allow(clippy::too_many_arguments)]
pub async fn classify_observation(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    root_item_id: ItemId,
    root: &Path,
    echo: &EchoTable,
    relative_path: &Path,
    action: WatchAction,
    now_ms: u64,
) -> Classification {
    let Some(components) = split_components(relative_path) else {
        return Classification::Ignored;
    };
    if components.is_empty() {
        return Classification::Ignored;
    }

    // 1. Resolve the item through the durable registry (case-insensitive
    //    Windows identity).
    let item_id = resolve_item(state, connection, root_item_id, &components).await;
    let full = root.join(relative_path);
    let facts = crate::sync::apply::probe(&full);
    let live = match &facts {
        crate::sync::apply::Probe::Present(live) => Some(live),
        _ => None,
    };

    // 2. Resolve echoes by the journaled paths even while the registry still
    //    names the rename source, or already hides a deleted item.
    if let Some(applied_item) = echo.matching_item(relative_path, &facts)
        && item_id.is_none_or(|item| item == applied_item) {
            return Classification::Echo {
                item_id: applied_item,
            };
        }
    if let Ok(actions) = state
        .list_local_actions(connection, Some(LocalActionState::InProgress))
        .await
    {
        for journal in &actions {
            let Some(journal_item) = journal.item_id else {
                continue;
            };
            if item_id.is_none_or(|item| item == journal_item)
                && echo_matches(journal, journal_item, relative_path)
                && facts != crate::sync::apply::Probe::Unreadable
                && live.is_none_or(|live| {
                    journal.expected_file_id.as_deref().is_none_or(|id| {
                        crate::sync::publish::parse_hex_file_id(id) == Some(live.identity.file_id)
                    })
                })
            {
                return Classification::Echo {
                    item_id: journal_item,
                };
            }
        }
    }
    // A failed second hop returns the action to Pending while the original
    // path is absent. Only its journaled NTFS object at the exact intermediate
    // may cover those observations; pending creates and foreign occupants
    // must remain genuine local work.
    if let Ok(actions) = state
        .list_local_actions(connection, Some(LocalActionState::Pending))
        .await
    {
        for journal in &actions {
            let Some(journal_item) = journal.item_id else {
                continue;
            };
            let Some(intermediate) = crate::sync::apply::case_rename_intermediate(journal) else {
                continue;
            };
            if facts == crate::sync::apply::Probe::Unreadable
                || item_id.is_some_and(|item| item != journal_item)
                || (relative_path != intermediate.as_path()
                    && ![journal.source_path.as_ref(), journal.target_path.as_ref()]
                        .into_iter()
                        .flatten()
                        .any(|path| path == relative_path))
            {
                continue;
            }
            let (Some(file_id), Some(expected_generation)) = (
                journal
                    .expected_file_id
                    .as_deref()
                    .and_then(crate::sync::publish::parse_hex_file_id),
                journal.expected_generation,
            ) else {
                continue;
            };
            if crate::sync::apply::probe(&root.join(journal.source_path.as_ref().unwrap()))
                != crate::sync::apply::Probe::Missing
            {
                continue;
            }
            let crate::sync::apply::Probe::Present(moved) =
                crate::sync::apply::probe(&root.join(&intermediate))
            else {
                continue;
            };
            let generation = match state.observation(connection, journal_item).await {
                Ok(observation) => {
                    observation.map_or(expected_generation, |observation| observation.generation)
                }
                Err(_) => continue,
            };
            if moved.identity.file_id == file_id && generation == expected_generation {
                return Classification::Echo {
                    item_id: journal_item,
                };
            }
        }
    }

    // 3. Exclusion gating: excluded subtrees never produce work.
    if let Some(item_id) = item_id
        && excluded_here(state, connection, item_id).await {
            return Classification::Excluded;
        }

    // A plain occupant of a pending or requeued `CreatePlaceholder` target is
    // never that item's content: the interrupted creation refused to
    // overwrite an occupant that is not its placeholder, so the occupant is
    // preserved as local work of its own at the contested name. A placeholder
    // occupant (the creation's own landed target, or a foreign reparse point)
    // keeps the normal classification below.
    if !matches!(
        action,
        WatchAction::Removed | WatchAction::RenamedFrom | WatchAction::RenamedTo
    )
        && let Some(live) = live
            && is_supported_new_entry(live, &components)
        {
            let is_directory = live.identity.attributes & 0x10 != 0; // FILE_ATTRIBUTE_DIRECTORY
            match create_target_occupant(state, connection, root_item_id, relative_path, live).await
            {
                Some(CreateTargetOccupant::FreshCreation { action_id }) => {
                    return Classification::Created {
                        item_id: ItemId::new(),
                        is_directory,
                        state: live.clone(),
                        replaces: Some(action_id),
                    };
                }
                Some(CreateTargetOccupant::ReplacementContent {
                    item_id,
                    completed,
                    same_object,
                }) => {
                    if completed && !same_object {
                        return Classification::Created {
                            item_id: ItemId::new(),
                            is_directory,
                            state: live.clone(),
                            replaces: None,
                        };
                    }
                    let observation = match state.observation(connection, item_id).await {
                        Ok(observation) => observation,
                        Err(_) => return Classification::RescanRequired,
                    };
                    if let Some(classification) = clean_presence_classification(
                        item_id,
                        observation.as_ref(),
                        live.usn.and_then(|usn| u64::try_from(usn).ok()),
                        hfdrive_windows::filesystem::volume::placeholder_state(
                            live.identity.attributes,
                            live.identity.reparse_tag,
                        )
                        .is_in_sync(),
                    ) {
                        return classification;
                    }
                    return Classification::ContentChanged {
                        item_id,
                        state: live.clone(),
                    };
                }
                Some(CreateTargetOccupant::Recorded) => return Classification::Ignored,
                None => {}
            }
        }

    if !matches!(
        action,
        WatchAction::Removed | WatchAction::RenamedFrom | WatchAction::RenamedTo
    )
        && let (Some(item_id), Some(live)) = (item_id, live.as_ref()) {
            let observation = match state.observation(connection, item_id).await {
                Ok(observation) => observation,
                Err(_) => return Classification::RescanRequired,
            };
            if let Some(classification) = clean_presence_classification(
                item_id,
                observation.as_ref(),
                live.usn.and_then(|usn| u64::try_from(usn).ok()),
                hfdrive_windows::filesystem::volume::placeholder_state(
                    live.identity.attributes,
                    live.identity.reparse_tag,
                )
                .is_in_sync(),
            ) {
                return classification;
            }
        }
    // 4. Disappearances require scan evidence.
    if matches!(action, WatchAction::Removed) || live.is_none() {
        return match item_id {
            Some(item_id) => Classification::Removed { item_id },
            None => Classification::UntrackedRemoval,
        };
    }

    let Some(state_now) = live.cloned() else {
        return Classification::Ignored;
    };

    // 5. Create / content / move classification.
    let _ = now_ms;
    match (item_id, action) {
        (None, _) => {
            if is_supported_new_entry(&state_now, &components) {
                let new_id = ItemId::new();
                let is_directory = state_now.identity.attributes & 0x10 != 0; // FILE_ATTRIBUTE_DIRECTORY
                Classification::Created {
                    item_id: new_id,
                    is_directory,
                    state: state_now,
                    replaces: None,
                }
            } else {
                Classification::Ignored
            }
        }
        (Some(item_id), WatchAction::RenamedFrom | WatchAction::RenamedTo) => {
            // The stable file identity decides: same identity at a new path is
            // a move of the known item.
            Classification::Moved {
                item_id,
                state: state_now,
            }
        }
        (Some(item_id), _) => Classification::ContentChanged {
            item_id,
            state: state_now,
        },
    }
}

/// The recorded fate of a plain local occupant at a pending or requeued
/// `CreatePlaceholder` target ([`create_target_occupant`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateTargetOccupant {
    /// No replacement intent has been recorded for the interrupted action
    /// yet (the crash window between the plan's durable records and its
    /// filesystem effects): the occupant is a separate local creation whose
    /// Create must commit as the action's replacement entry.
    FreshCreation { action_id: ActionId },
    /// The action's replacement entry exists: the occupant is that entry's
    /// item's content, never the create target's. `completed` selects fresh
    /// creation only after clean-presence evidence rules out an unchanged scan.
    ReplacementContent {
        item_id: ItemId,
        completed: bool,
        same_object: bool,
    },
    /// The replacement entry exists and its item takes no content: the
    /// observation is bookkeeping only, never a second identity and never a
    /// rewrite of the recorded replacement.
    Recorded,
}

fn paths_equivalent(left: &Path, right: &Path) -> bool {
    let Some(left) = split_components(left) else {
        return false;
    };
    let Some(right) = split_components(right) else {
        return false;
    };
    left.len() == right.len()
        && left
            .iter()
            .zip(right.iter())
            .all(|(left, right)| names_equivalent(left, right))
}

/// Decides how a plain local occupant of a pending or requeued
/// `CreatePlaceholder` target must be recorded. The interrupted creation
/// refuses to overwrite an occupant that is not its placeholder, so such an
/// occupant is never the create target's content: it is either a separate
/// local creation or the file of the replacement entry that already records
/// it. `None` means the path is not a contested create target and normal
/// classification applies.
pub async fn create_target_occupant(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    root_item_id: ItemId,
    relative_path: &Path,
    occupant: &FileState,
) -> Option<CreateTargetOccupant> {
    let occupant_is_directory = occupant.identity.attributes & 0x10 != 0;
    let actions = state.list_local_actions(connection, None).await.ok()?;
    let action = actions.iter().find(|action| {
        action.kind == hfdrive_state::LocalActionKind::CreatePlaceholder
            && matches!(
                action.state,
                LocalActionState::Pending | LocalActionState::Requeued
            )
            && action
                .target_path
                .as_deref()
                .is_some_and(|target| paths_equivalent(target, relative_path))
    })?;
    // The action UUID identifies its replacement, exactly as in the requeued
    // intent path: one replacement per interrupted action, never a second one.
    let operation = OperationId::from_uuid(*action.action_id.as_uuid()).ok()?;
    let Some(replacement) = state.outbox_entry(connection, operation).await.ok()? else {
        return Some(CreateTargetOccupant::FreshCreation {
            action_id: action.action_id,
        });
    };
    let completed = replacement.state == OutboxState::Complete;
    let item = state.item(connection, replacement.item_id?).await.ok()??;
    let file_id_matches = |candidate: &hfdrive_state::ItemRecord| {
        candidate
            .metadata_json
            .get("file_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|file_id| {
                crate::sync::publish::parse_hex_file_id(file_id) == Some(occupant.identity.file_id)
            })
    };
    let same_object = item
        .metadata_json
        .get("file_id")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|file_id| {
            crate::sync::publish::parse_hex_file_id(file_id) == Some(occupant.identity.file_id)
        });
    if completed && !same_object {
        // A previous post-completion replacement may already have created the
        // current occupant's item. Resolve the historical target, not the
        // original item's possibly renamed current location.
        let components = split_components(relative_path)?;
        let target_name = components.last()?;
        let parent = if components.len() == 1 {
            Some(root_item_id)
        } else {
            resolve_item(
                state,
                connection,
                root_item_id,
                &components[..components.len() - 1],
            )
            .await
        }?;
        if let Ok(children) = state
            .list_children(connection, Some(parent), false)
            .await
        {
            for child in children {
                if child.item_id != item.item_id
                    && names_equivalent(&child.name, target_name)
                    && file_id_matches(&child)
                {
                    return Some(CreateTargetOccupant::ReplacementContent {
                        item_id: child.item_id,
                        completed: false,
                        same_object: true,
                    });
                }
            }
        }
    }
    if completed || (item.kind == ItemKind::File && !occupant_is_directory) {
        Some(CreateTargetOccupant::ReplacementContent {
            item_id: item.item_id,
            completed,
            same_object,
        })
    } else {
        Some(CreateTargetOccupant::Recorded)
    }
}

/// Resolves a relative name chain to a known item id. The chain is anchored
/// at the connection's root directory item, so the first lookup lists the
/// root's children rather than the root itself.
pub async fn resolve_item(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    root_item_id: ItemId,
    components: &[String],
) -> Option<ItemId> {
    if components.is_empty() {
        return Some(root_item_id);
    }
    let mut parent: Option<ItemId> = Some(root_item_id);
    let mut current: Option<ItemId> = None;
    for name in components {
        let children = state.list_children(connection, parent, false).await.ok()?;
        let mut found = None;
        for child in &children {
            if names_equivalent(&child.name, name) {
                found = Some(child.item_id);
                break;
            }
        }
        current = found;
        parent = current;
        current?;
    }
    current
}

/// True when the item (or an ancestor) carries a selective-sync exclusion.
pub async fn excluded_here(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    item_id: ItemId,
) -> bool {
    let mut current = Some(item_id);
    let mut depth = 0;
    while let Some(id) = current {
        if depth > 512 {
            return true;
        }
        match state.observation(connection, id).await {
            Ok(Some(observation)) if observation.excluded => return true,
            Ok(Some(_)) | Ok(None) => {}
            Err(_) => return true,
        }
        current = match state.item(connection, id).await {
            Ok(Some(item)) => item.parent_id,
            _ => None,
        };
        depth += 1;
    }
    false
}

fn is_supported_new_entry(state: &FileState, components: &[String]) -> bool {
    if components
        .iter()
        .any(|name| hfdrive_windows::filesystem::names::validate_component(name).is_err())
    {
        return false;
    }
    // Foreign reparse points, EFS and multiply linked files are preserved
    // locally with actionable errors; they never become managed items.
    !state.identity.is_reparse_point()
        && !state.identity.is_encrypted()
        && !state.identity.has_multiple_links()
}

/// Classifies one USN catch-up result against the scan evidence rules.
pub fn usn_catchup_outcome(catch_up: &hfdrive_windows::filesystem::CatchUp) -> ScanOutcome {
    match catch_up {
        hfdrive_windows::filesystem::CatchUp::Advanced { changes, .. } => ScanOutcome::Complete {
            entries: changes.len(),
            usn_cursor: None,
        },
        hfdrive_windows::filesystem::CatchUp::Reset(_) => ScanOutcome::Incomplete { entries: 0 },
    }
}

/// Builds the display metadata pair for a captured local file.
pub fn display_for(state: &FileState, name: &str) -> (String, String) {
    (
        name.to_owned(),
        display_timestamp(state.last_write_time_100ns),
    )
}

/// Tracks the pending classification of a disappearance until scan evidence
/// arrives. Parked removals are re-checked, never dropped and never turned
/// into tombstones early.
#[derive(Default)]
pub struct PendingRemovals {
    parked: HashMap<ItemId, (PathBuf, u64)>,
}

impl PendingRemovals {
    pub fn park(&mut self, item_id: ItemId, path: PathBuf, now_ms: u64) {
        self.parked.insert(item_id, (path, now_ms));
    }

    /// Releases parked removals only when deletion evidence allows.
    pub fn release(&mut self, evidence: bool) -> Vec<ItemId> {
        if !evidence {
            return Vec::new();
        }
        let ids: Vec<_> = self.parked.keys().copied().collect();
        for id in &ids {
            self.parked.remove(id);
        }
        ids
    }

    pub fn len(&self) -> usize {
        self.parked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.parked.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::ids::ConnectionId;
    use hfdrive_state::LocalActionKind;

    #[test]
    fn clean_presence_materializes_generation_zero_without_hiding_newer_work() {
        let item_id = ItemId::new();
        let mut observation = hfdrive_state::LocalObservation {
            connection_id: ConnectionId::new(),
            item_id,
            generation: 0,
            observed_usn: None,
            dirty: false,
            pin_requested: false,
            pin_complete: false,
            excluded: false,
            scan_epoch: 0,
        };
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), Some(17), true),
            Some(Classification::Materialized {
                item_id,
                observed_usn: Some(17)
            }),
        );
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), None, false),
            None
        );
        observation.observed_usn = Some(17);
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), Some(17), false),
            Some(Classification::Materialized {
                item_id,
                observed_usn: Some(17)
            }),
        );
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), Some(18), false),
            None
        );
        observation.dirty = true;
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), Some(17), true),
            Some(Classification::Ignored)
        );
        observation.generation = 2;
        assert_eq!(
            clean_presence_classification(item_id, Some(&observation), Some(17), true),
            Some(Classification::Ignored)
        );
    }

    fn action(item_id: ItemId, state: LocalActionState) -> LocalAction {
        LocalAction {
            connection_id: ConnectionId::new(),
            action_id: hfdrive_core::ids::ActionId::new(),
            item_id: Some(item_id),
            kind: LocalActionKind::UpdatePlaceholder,
            expected_file_id: None,
            expected_generation: Some(1),
            expected_usn: Some(42),
            old_version: None,
            new_version: None,
            source_path: None,
            target_path: Some(PathBuf::from("docs\\report.txt")),
            recovery_path: None,
            state,
        }
    }

    #[test]
    fn provider_applied_actions_absorb_matching_observations() {
        let item = ItemId::new();
        let active = action(item, LocalActionState::InProgress);
        assert!(echo_matches(&active, item, Path::new("docs\\report.txt")));
        assert!(!echo_matches(
            &action(item, LocalActionState::Pending),
            item,
            Path::new("docs\\report.txt")
        ));
        assert!(!echo_matches(&active, item, Path::new("report.txt")));
        let done = action(item, LocalActionState::Applied);
        assert!(echo_matches(&done, item, Path::new("docs\\report.txt")));
        let requeued = action(item, LocalActionState::Requeued);
        assert!(!echo_matches(
            &requeued,
            item,
            Path::new("docs\\report.txt")
        ));
        // A replaced action's retired row is kept as `Requeued` history and
        // never applied: its paths must never absorb a later user edit as an
        // echo.
        let retired = action(item, LocalActionState::Requeued);
        assert!(!echo_matches(&retired, item, Path::new("docs\\report.txt")));
        let other = action(ItemId::new(), LocalActionState::InProgress);
        assert!(!echo_matches(&other, item, Path::new("docs\\report.txt")));
        assert!(!echo_matches(&active, item, Path::new("docs\\other.txt")));
    }

    #[test]
    fn coalescing_merges_work_but_never_loses_the_newest_generation() {
        let item = ItemId::new();
        let mut coalescer = Coalescer::new();
        for generation in 1..=3 {
            coalescer.push(
                item,
                CoalescedChange {
                    fact: Classification::ContentChanged {
                        item_id: item,
                        state: dummy_state(),
                    },
                    observed_generation: generation,
                    modified_at: None,
                },
            );
        }
        let ready = coalescer.drain_ready(std::time::Instant::now() + COALESCE_WINDOW);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].1.observed_generation, 3);
    }

    #[test]
    fn deletions_require_completed_scan_evidence() {
        let none = None;
        assert!(!deletion_evidence(&none));
        let invalidated = Some(ScanState {
            connection_id: ConnectionId::new(),
            cursor: None,
            pending_head_refresh: false,
            head_refresh_generation: 0,
            volume_id: "vol".into(),
            journal_id: "j".into(),
            usn_cursor: Some(7),
            scan_epoch: 1,
            scan_complete: true,
            scan_invalidated: true,
        });
        assert!(!deletion_evidence(&invalidated));
        let complete = Some(ScanState {
            scan_invalidated: false,
            ..invalidated.clone().unwrap()
        });
        assert!(deletion_evidence(&complete));
    }

    #[test]
    fn overflow_and_incomplete_scans_void_deletion_evidence() {
        let complete = ScanReport {
            complete: true,
            entries: 10,
            denied: vec![],
            overflow: false,
        };
        assert_eq!(
            scan_outcome(&complete),
            ScanOutcome::Complete {
                entries: 10,
                usn_cursor: None
            }
        );
        let overflowed = ScanReport {
            complete: false,
            entries: 10,
            denied: vec![],
            overflow: true,
        };
        assert_eq!(
            scan_outcome(&overflowed),
            ScanOutcome::Incomplete { entries: 10 }
        );
        let denied = ScanReport {
            complete: false,
            entries: 3,
            denied: vec![PathBuf::from("locked")],
            overflow: false,
        };
        assert_eq!(
            scan_outcome(&denied),
            ScanOutcome::Incomplete { entries: 3 }
        );
    }

    #[test]
    fn parked_removals_stay_parked_without_evidence() {
        let mut pending = PendingRemovals::default();
        pending.park(ItemId::new(), PathBuf::from("gone.txt"), 1);
        assert!(pending.release(false).is_empty());
        assert_eq!(pending.len(), 1);
        assert_eq!(pending.release(true).len(), 1);
        assert!(pending.is_empty());
    }

    fn raw(name: &str, action: WatchAction) -> RawObservation {
        RawObservation {
            relative_path: PathBuf::from(name),
            action,
        }
    }

    #[test]
    fn deadline_is_per_path_last_event_plus_quiet_window() {
        let quiet = COALESCE_WINDOW;
        let t0 = std::time::Instant::now();
        let mut debounce = PathDebounce::new(quiet);
        debounce.record("a.txt".into(), raw("a.txt", WatchAction::Modified), t0);
        debounce.record("b.txt".into(), raw("b.txt", WatchAction::Modified), t0);
        assert_eq!(debounce.next_deadline(), Some(t0 + quiet));

        // A later event for `a.txt` postpones only that path's deadline.
        let t1 = t0 + quiet / 4;
        debounce.record("a.txt".into(), raw("a.txt", WatchAction::Modified), t1);
        assert_eq!(
            debounce.next_deadline(),
            Some(t0 + quiet),
            "b.txt still owns the earliest deadline"
        );
        let due = debounce.drain_due(t0 + quiet);
        assert_eq!(due.len(), 1, "only b.txt is due");
        assert_eq!(due[0].relative_path, PathBuf::from("b.txt"));
        assert_eq!(debounce.next_deadline(), Some(t1 + quiet));
    }

    #[test]
    fn continuous_writes_postpone_only_the_written_path() {
        let quiet = COALESCE_WINDOW;
        let t0 = std::time::Instant::now();
        let mut debounce = PathDebounce::new(quiet);
        debounce.record(
            "busy.bin".into(),
            raw("busy.bin", WatchAction::Modified),
            t0,
        );
        debounce.record(
            "idle.txt".into(),
            raw("idle.txt", WatchAction::Modified),
            t0,
        );

        // Continuous writes keep moving busy.bin's deadline forward.
        for step in 1..=5 {
            let at = t0 + quiet / 8 * step;
            debounce.record(
                "busy.bin".into(),
                raw("busy.bin", WatchAction::Modified),
                at,
            );
        }
        let t_end = t0 + quiet / 8 * 5;
        assert_eq!(
            debounce.next_deadline(),
            Some(t0 + quiet),
            "idle.txt is still due first"
        );

        let due = debounce.drain_due(t0 + quiet);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].relative_path, PathBuf::from("idle.txt"));

        // busy.bin is due exactly one quiet window after its last event — not
        // later, and without a full extra tick of slack.
        assert!(
            debounce
                .drain_due(t_end + quiet - std::time::Duration::from_millis(1))
                .is_empty()
        );
        let due = debounce.drain_due(t_end + quiet);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].relative_path, PathBuf::from("busy.bin"));
    }

    #[test]
    fn a_ready_path_drains_at_its_deadline_without_extra_tick_delay() {
        let quiet = COALESCE_WINDOW;
        let t0 = std::time::Instant::now();
        let mut debounce = PathDebounce::new(quiet);
        debounce.record("a.txt".into(), raw("a.txt", WatchAction::Modified), t0);

        // The runtime sleeps until exactly this deadline: one quiet window
        // after the last event, with no fixed-tick quantization.
        assert_eq!(debounce.next_deadline(), Some(t0 + quiet));
        assert!(
            debounce
                .drain_due(t0 + quiet - std::time::Duration::from_nanos(1))
                .is_empty()
        );
        let due = debounce.drain_due(t0 + quiet);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].relative_path, PathBuf::from("a.txt"));
        assert!(debounce.is_empty());
        assert_eq!(debounce.next_deadline(), None);
    }

    #[test]
    fn drain_order_is_observation_order_across_mixed_deadlines() {
        let quiet = COALESCE_WINDOW;
        let t0 = std::time::Instant::now();
        let mut debounce = PathDebounce::new(quiet);
        debounce.record("z.txt".into(), raw("z.txt", WatchAction::Modified), t0);
        debounce.record(
            "m.txt".into(),
            raw("m.txt", WatchAction::Modified),
            t0 + quiet / 8,
        );
        debounce.record(
            "a.txt".into(),
            raw("a.txt", WatchAction::Added),
            t0 + quiet / 4,
        );
        let due = debounce.drain_due(t0 + quiet * 2);
        let names: Vec<_> = due
            .iter()
            .map(|o| o.relative_path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["z.txt", "m.txt", "a.txt"]);
    }

    #[test]
    fn empty_debounce_has_no_deadline() {
        let mut debounce = PathDebounce::new(COALESCE_WINDOW);
        assert_eq!(debounce.next_deadline(), None);
        assert!(debounce.drain_due(std::time::Instant::now()).is_empty());
        assert!(debounce.is_empty());
    }

    #[test]
    fn delayed_echo_consumption_keeps_other_paths_and_exposes_later_edits() {
        let item = ItemId::new();
        let mut table = EchoTable::default();
        let directory = tempfile::tempdir().unwrap();
        let mut applied = action(item, LocalActionState::Applied);
        applied.kind = LocalActionKind::Rename;
        applied.source_path = Some("before.txt".into());
        applied.target_path = Some("after.txt".into());
        let target = applied.target_path.as_ref().unwrap();
        table.note_applied(&applied, directory.path());

        // Drive an arbitrarily delayed queue deterministically. Echo coverage
        // has no clock/deadline, even when another action is applied first.
        let queued_at = std::time::Instant::now();
        let delayed_until = queued_at + std::time::Duration::from_secs(300);
        let mut queue = PathDebounce::new(COALESCE_WINDOW);
        queue.record(
            "before.txt".into(),
            raw("before.txt", WatchAction::RenamedFrom),
            queued_at,
        );
        queue.record(
            "after.txt".into(),
            raw("after.txt", WatchAction::RenamedTo),
            delayed_until,
        );
        table.note_applied(
            &action(ItemId::new(), LocalActionState::Applied),
            directory.path(),
        );
        let first = queue.drain_due(delayed_until).remove(0);
        assert_eq!(
            table.matching_item(&first.relative_path, &crate::sync::apply::Probe::Missing),
            Some(item)
        );
        table.forget(&first.relative_path);
        assert!(
            table.in_window(item),
            "the rename target has not been consumed"
        );
        assert_eq!(
            table.matching_item(target, &crate::sync::apply::Probe::Missing),
            Some(item)
        );
        let second = queue.drain_due(delayed_until + COALESCE_WINDOW).remove(0);
        table.forget(&second.relative_path);
        assert!(!table.in_window(item));
        assert_eq!(
            table.matching_item(target, &crate::sync::apply::Probe::Missing),
            None
        );

        // Even identical metadata cannot reuse consumed coverage, and changed
        // bytes do not match still-unconsumed provider facts.
        let original = crate::sync::apply::Probe::Present(dummy_state());
        table
            .applied
            .insert(target.clone(), (item, original.clone()));
        let mut changed = dummy_state();
        changed.size = 7;
        assert_eq!(
            table.matching_item(target, &crate::sync::apply::Probe::Present(changed)),
            None
        );
        table.forget(target);
        assert_eq!(table.matching_item(target, &original), None);
    }

    fn dummy_state() -> FileState {
        FileState {
            identity: hfdrive_windows::filesystem::volume::FileIdentity {
                volume_serial_number: 1,
                file_id: [0; 16],
                link_count: 1,
                attributes: 0x20,
                reparse_tag: 0,
            },
            size: 0,
            last_write_time_100ns: 0,
            usn: None,
        }
    }
}
