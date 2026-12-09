//! Real activity projection for the read-only `list_activity` endpoint.
//!
//! One record here is one piece of *actual unfinished work* of one
//! connection: a durable outbox intent, a journaled local action, a transfer
//! journal row, or a live in-flight CFAPI request from the engine's live-work
//! registry. Nothing is synthesized at projection time:
//!
//! * `started_at` is the row's persisted `created_at_ms` (or the live request's
//!   real dispatch time) rendered as RFC 3339. A missing/zero start time is an
//!   explicit error, never a fabricated epoch timestamp and never
//!   projection-time "now".
//! * `item_name` is real name evidence: the intent's own name, the item
//!   registry's relative path, a journaled action path, a live request path
//!   hint, or the persisted base item record. Internal object keys are never
//!   names. A record whose name evidence is missing produces an explicit
//!   unavailable error — it is never silently dropped.
//! * `bytes_total` is a real known total (staged capture size, bound payload
//!   size, range span, live span length, or exactly `0` for metadata-only work
//!   that moves no bytes). It is `None` when the total is genuinely unknown.
//!   `bytes_completed` counts only real bytes at rest: the live fetch
//!   counter's delivered bytes for hydration, and for uploads only durable
//!   upload bytes — a bound payload whose bytes are at its key, or content
//!   whose CAS upload completed (the payload journal's CAS checkpoint; see
//!   [`crate::sync::outbox::PayloadCheckpoints::durable_completed_bytes`]).
//!   The ingestion boundary proves bytes were processed and verified, never
//!   that they durably uploaded, so an upload whose CAS commit is blocked or
//!   rejected completes at 0. Work with no such evidence reports `0` rather
//!   than an invented count: planned sizes (`logical_bytes`, the staged
//!   capture size), the ingestion checkpoint's size and `wire_bytes` are
//!   never presented as completed bytes.
//! * `send_progress_bytes` is the upload path's separate live
//!   send/processing estimate (its own observed byte count; see
//!   [`crate::sync::outbox::PayloadCheckpoints::send_progress_bytes`]):
//!   display-only forward movement that can reach `bytes_total` while the
//!   CAS upload is still blocked and is never durable completion. It is
//!   `None` when no payload round observed any movement, and it is only
//!   carried on pages the client explicitly opted in to
//!   ([`wire::ListActivityRequest::include_send_progress`]); un-opted pages
//!   and unsolicited `activity_changed` payloads stay exactly the IPC 1.0
//!   record shape that old strict decoders read.
//! * `last_error` is the persisted [`WorkErrorRow`] of the row: the classified
//!   code captured at the failure site plus its safe detail. A `Failed` record
//!   without one is an explicit error.
//!
//! One content upload is exactly one piece of unfinished work. The actual
//! upload path journals its payload round in the connection's transfer
//! journal under its operation; while that outbox entry is unfinished the
//! journal row is that entry's own payload journal and is consolidated into
//! the outbox record instead of surfacing as a second, companion row at zero
//! progress. Consolidation is decided in the transfer query itself, before
//! its page limit (`list_projectable_transfer_rows`): excluded companion
//! journals never occupy the window, so one bounded query answers with
//! projectable rows and a later independent transfer can never be starved
//! out of the merged page. A journal row whose operation already finished is
//! real leftover work and projects itself.
//!
//! # Stage contract
//!
//! Stages are the fixed wire vocabulary ([`wire::ActivityPhase`]); the wire
//! carries no separate "metadata" phase, so metadata-only work uses direction
//! [`wire::ActivityDirection::Metadata`] with the publication or local-
//! application phase:
//!
//! | work | direction | phase |
//! |------|-----------|-------|
//! | content intent, observed, no capture yet | `upload` | `observed` |
//! | metadata-only intent (directory/empty-file create, move), observed | `metadata` | `observed` |
//! | bound snapshot still capturing | `upload` | `snapshot` |
//! | staged capture / payload round (`SnapshotReady`, `PayloadReady`) | `upload` | `uploading` |
//! | candidate persisted / uncertain write (`MetadataReady`, `PublishUnknown`) | `upload` (content) or `metadata` | `publishing` |
//! | local application of a create/update/hydrate/restore | `download` | `downloading` |
//! | local application of a rename/delete | `metadata` | `downloading` |
//! | any row with a recorded work failure | unchanged | `failed` |
//!
//! Local application is the remote-to-local half of the sync cycle; the
//! direction field distinguishes content application (`download`) from
//! metadata-only application (`metadata`), which is what "rename/delete ->
//! metadata" fixes in this vocabulary. Metadata-only intents skip the content
//! states entirely (they go `Observed -> MetadataReady`), so they never
//! project `snapshot` or `uploading`.
//!
//! # Paging
//!
//! Sources are merged in the stable global key order
//! `(unix milliseconds, source rank, work UUID)` with ranks `0` outbox,
//! `1` action, `2` transfer, `3` live. The continuation cursor is
//! `activity-v1:<connection>:<ms>:<rank>:<uuid>`, bound to the connection that
//! produced it; a foreign or malformed cursor is rejected. Each source is
//! asked for `limit + 1` rows strictly after its rank-adjusted position
//! (a rank below the cursor rank starts after the `max` UUID at the cursor
//! timestamp, a rank above after the `nil` UUID, the same rank after the exact
//! UUID), so no source ever materializes an offset prefix. Pages stop at the
//! request limit or at the frame budget, whichever comes first; a record that
//! cannot fit even alone is an explicit error rather than an infinite cursor
//! loop. A terminal empty first page (no cursor) is the proof of idle: every
//! source was queried from its beginning.

use std::collections::HashMap;
use std::path::Path;

use hfdrive_core::format::{self, is_canonical_timestamp};
use hfdrive_core::ids::{ConnectionId, ItemId};
use hfdrive_protocol as wire;
use hfdrive_state::{
    AccountStore, ActionWorkRow, LocalAction, LocalActionKind, LocalActionState, OutboxEntry,
    OutboxState, OutboxWorkRow, RetryClass, SnapshotStatus, TransferDirection, TransferRecord,
    TransferState, TransferWorkRow, WorkErrorKind, WorkErrorRow, WorkPageCursor,
};
use uuid::Uuid;

use crate::sync::activity::{LiveWorkKind, LiveWorkView};
use crate::sync::outbox::{SyncIntent, parse_intent};
use crate::sync::publish::{PublishError, load_journal, parse_journal_document};
use crate::{
    Provider, operations::error, operations::internal, operations::state_error, storage::invalid,
};

/// Merged-source ranks in the global `(ms, rank, uuid)` order.
const RANK_OUTBOX: u8 = 0;
const RANK_ACTION: u8 = 1;
const RANK_TRANSFER: u8 = 2;
const RANK_LIVE: u8 = 3;

/// The maximum UUID: the position after every equal-time record of a lower
/// source rank.
const MAX_UUID: Uuid = Uuid::from_bytes([0xFF; 16]);

/// Cursor grammar version prefix.
const CURSOR_PREFIX: &str = "activity-v1";

/// Room reserved inside the 1 MiB frame for the envelope, result wrapper and
/// continuation cursor; records are truncated to the remainder.
const FRAME_MARGIN_BYTES: usize = 8 * 1024;
const ITEMS_BUDGET_BYTES: usize = wire::MAX_FRAME_BYTES - FRAME_MARGIN_BYTES;

/// Bound on the item-registry parent walk; beyond this the persisted
/// namespace is corrupt and projection fails closed instead of looping.
const MAX_PATH_DEPTH: usize = 512;

// ---------------------------------------------------------------------------
// Keyset positions
// ---------------------------------------------------------------------------

/// One position in the merged `(unix ms, source rank, work UUID)` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActivityPosition {
    created_at_ms: u64,
    rank: u8,
    work_id: Uuid,
}

/// The rank-adjusted position each durable source resumes from. The same rank
/// resumes after the exact UUID; a lower rank excludes the cursor timestamp
/// entirely (`max` UUID at that time); a higher rank includes every record at
/// the cursor timestamp (`nil` UUID at that time). `None` starts at the
/// beginning of the stream — the only start that can prove idle. Positions are
/// pure ordered positions, not row anchors: a deleted row's cursor keeps
/// working, and the `nil`/`max` sentinels are ordinary positions.
fn source_after(cursor: Option<&ActivityPosition>, rank: u8) -> Option<(u64, Uuid)> {
    let cursor = cursor?;
    Some(match rank.cmp(&cursor.rank) {
        std::cmp::Ordering::Equal => (cursor.created_at_ms, cursor.work_id),
        std::cmp::Ordering::Less => (cursor.created_at_ms, MAX_UUID),
        std::cmp::Ordering::Greater => (cursor.created_at_ms, Uuid::nil()),
    })
}

/// The same position in the state layer's keyset shape.
fn state_after(cursor: Option<&ActivityPosition>, rank: u8) -> Option<WorkPageCursor> {
    source_after(cursor, rank).map(|(created_at_ms, work_id)| WorkPageCursor {
        created_at_ms,
        work_id,
    })
}

/// The inclusive `(created_at_ms, transfer_id)` upper bound capping one
/// page's transfer-scan lookahead. `pool` holds only the **other** sources'
/// rows (outbox, action, live): once they alone prove `limit + 1` rows, no
/// transfer row ranked above their `(limit + 1)`-th key can reach this page
/// — the page is already filled below it and "more work exists" is already
/// proved — so the transfer source stops scanning there instead of walking
/// the whole excluded companion suffix on every page. The translation into
/// the transfer source's own keyset order only ever **widens** the bound
/// (never narrows): an over-inclusive bound costs rows that cannot fit the
/// page, while an under-inclusive one would lose real work from the walk.
fn transfer_lookahead_bound(pool: &[Keyed], limit: u32) -> Option<WorkPageCursor> {
    let need = limit as usize + 1;
    if limit == 0 || pool.len() < need {
        // No boundary proved by the other sources (or a degenerate page):
        // the transfer fill itself must answer completely.
        return None;
    }
    let mut keys: Vec<(u64, u8, Uuid)> = pool.iter().map(|row| row.key).collect();
    keys.sort_unstable();
    // The page's own cutoff is the limit-th row: the page is full at it, so
    // no transfer row above it can reach the page. (The `(limit + 1)`-th row
    // proves the continuation but would rescan the intervening
    // nonprojectable transfer history on every probe.)
    let (boundary_ms, boundary_rank, boundary_id) = keys[limit as usize - 1];
    let bound = match boundary_rank.cmp(&RANK_TRANSFER) {
        // Every transfer row at the boundary's millisecond is below it.
        std::cmp::Ordering::Greater => WorkPageCursor {
            created_at_ms: boundary_ms,
            work_id: MAX_UUID,
        },
        // No transfer row at the boundary's millisecond can be below it;
        // widened to the whole millisecond at zero rather than narrowed.
        std::cmp::Ordering::Less => WorkPageCursor {
            created_at_ms: boundary_ms.saturating_sub(1),
            work_id: MAX_UUID,
        },
        // Same rank: the id comparison is exact (total even though the
        // boundary is never a transfer row here).
        std::cmp::Ordering::Equal => WorkPageCursor {
            created_at_ms: boundary_ms,
            work_id: boundary_id,
        },
    };
    Some(bound)
}

fn encode_cursor(connection: ConnectionId, position: &ActivityPosition) -> String {
    format!(
        "{CURSOR_PREFIX}:{connection}:{}:{}:{}",
        position.created_at_ms, position.rank, position.work_id
    )
}

fn decode_cursor(
    text: &str,
    connection: ConnectionId,
) -> Result<ActivityPosition, wire::ProtocolError> {
    let mut parts = text.split(':');
    if parts.next() != Some(CURSOR_PREFIX) {
        return Err(invalid("Invalid activity continuation cursor"));
    }
    if parts.next() != Some(connection.to_string().as_str()) {
        return Err(invalid("Activity cursor belongs to a different connection"));
    }
    let created_at_ms = parts
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| invalid("Invalid activity continuation cursor"))?;
    let rank = parts
        .next()
        .and_then(|value| value.parse::<u8>().ok())
        .filter(|rank| *rank <= RANK_LIVE)
        .ok_or_else(|| invalid("Invalid activity continuation cursor"))?;
    // Canonical lowercase hyphenated spelling only: the cursor is opaque and
    // the endpoint only ever emits that form.
    let work_id = parts
        .next()
        .and_then(|value| {
            let id = Uuid::parse_str(value).ok()?;
            (id.hyphenated().to_string() == value).then_some(id)
        })
        .ok_or_else(|| invalid("Invalid activity continuation cursor"))?;
    if parts.next().is_some() {
        return Err(invalid("Invalid activity continuation cursor"));
    }
    Ok(ActivityPosition {
        created_at_ms,
        rank,
        work_id,
    })
}

// ---------------------------------------------------------------------------
// Identity, time and error projection
// ---------------------------------------------------------------------------

/// The durable identity of one activity record: UUIDv5 under the connection
/// over `<kind>/<work id>`. Deriving it keeps upload journal rows (whose
/// transfer id equals their operation id) distinct from their outbox rows.
fn durable_activity_id(connection: ConnectionId, kind: &str, work_id: Uuid) -> Uuid {
    Uuid::new_v5(connection.as_uuid(), format!("{kind}/{work_id}").as_bytes())
}

/// RFC 3339 UTC, whole seconds, from real persisted/dispatch unix
/// milliseconds. Zero means the start evidence is unavailable and is an
/// explicit error — never a fabricated epoch timestamp.
fn activity_timestamp(milliseconds: u64) -> Result<String, wire::ProtocolError> {
    if milliseconds == 0 {
        return Err(unavailable_evidence(
            "activity record has no real start time evidence",
        ));
    }
    let seconds = i64::try_from(milliseconds / 1_000)
        .map_err(|_| unavailable_evidence("activity start time is out of range"))?;
    let at = time::OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| unavailable_evidence("activity start time is out of range"))?;
    let formatted = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    if is_canonical_timestamp(&formatted) {
        Ok(formatted)
    } else {
        Err(unavailable_evidence("activity start time is out of range"))
    }
}

/// Projects one persisted work failure. The classified code is preserved
/// exactly: when it is a protocol code it fills the code field; otherwise the
/// code field is `internal` and the classified code leads the message
/// (`"<classified code>: <safe detail>"`), so consumers can always classify on
/// the stable `codes::*` spelling without widening the wire shape.
fn work_error_object(row: &WorkErrorRow) -> wire::ErrorObject {
    let detail = row.error_detail.trim();
    let message = if detail.is_empty() {
        row.error_code.clone()
    } else {
        detail.to_owned()
    };
    match wire::ProtocolErrorCode::from_wire(&row.error_code) {
        Some(code) => wire::ErrorObject {
            code,
            message,
            retry_after_ms: None,
        },
        None => wire::ErrorObject {
            code: wire::ProtocolErrorCode::Internal,
            message: if detail.is_empty() {
                row.error_code.clone()
            } else {
                format!("{}: {message}", row.error_code)
            },
            retry_after_ms: None,
        },
    }
}

/// Missing name/start/failure evidence is always explicit: the same
/// fail-closed class conflicts use for missing kind/revision evidence.
fn unavailable_evidence(detail: &'static str) -> wire::ProtocolError {
    error(wire::ProtocolErrorCode::UnsupportedFormat, detail)
}

// ---------------------------------------------------------------------------
// Stage classification
// ---------------------------------------------------------------------------

/// What kind of change one outbox intent describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeClass {
    /// Content publication (create with content, content edit, move + content).
    ContentUpload,
    /// Version rebinding with payload reuse (restore, conflict resolve).
    Rebind,
    /// New item without content records (directory or empty file).
    Create,
    /// Location change only.
    Move,
    /// Deletion.
    Delete,
}

fn change_class(intent: &SyncIntent) -> ChangeClass {
    match intent {
        SyncIntent::Create {
            content: Some(_), ..
        }
        | SyncIntent::Content { .. }
        | SyncIntent::MoveAndContent { .. } => ChangeClass::ContentUpload,
        SyncIntent::Create { content: None, .. } => ChangeClass::Create,
        SyncIntent::Move { .. } => ChangeClass::Move,
        SyncIntent::Delete { .. } => ChangeClass::Delete,
        SyncIntent::Restore { .. } | SyncIntent::Resolve { .. } => ChangeClass::Rebind,
    }
}

/// The stage of one outbox record from its durable evidence alone.
fn outbox_stage(
    class: ChangeClass,
    state: OutboxState,
    capture: Option<SnapshotStatus>,
    has_object: bool,
) -> Result<(wire::ActivityDirection, wire::ActivityPhase), wire::ProtocolError> {
    use wire::ActivityDirection as Direction;
    use wire::ActivityPhase as Phase;
    let content = matches!(class, ChangeClass::ContentUpload | ChangeClass::Rebind);
    let pre_apply = if content {
        Direction::Upload
    } else {
        Direction::Metadata
    };
    Ok(match state {
        OutboxState::Complete => {
            return Err(unavailable_evidence(
                "a finished record reached the unfinished activity listing",
            ));
        }
        OutboxState::Observed => {
            if matches!(capture, Some(SnapshotStatus::Capturing)) {
                // A capture is bound and still running.
                (Direction::Upload, Phase::Snapshot)
            } else if has_object {
                // Payload already bound (rebased): publication is what remains.
                (Direction::Upload, Phase::Publishing)
            } else if matches!(
                capture,
                Some(SnapshotStatus::Ready | SnapshotStatus::Consumed | SnapshotStatus::Released)
            ) {
                // Staged capture: the payload upload round is what remains.
                (Direction::Upload, Phase::Uploading)
            } else {
                (pre_apply, Phase::Observed)
            }
        }
        OutboxState::SnapshotReady | OutboxState::PayloadReady => {
            (Direction::Upload, Phase::Uploading)
        }
        OutboxState::MetadataReady | OutboxState::PublishUnknown => (pre_apply, Phase::Publishing),
        OutboxState::Published | OutboxState::LocalApplyPending => match class {
            // Local application: create/update/hydrate/restore bring content
            // availability down, rename/delete are metadata-only.
            ChangeClass::Move | ChangeClass::Delete => (Direction::Metadata, Phase::Downloading),
            _ => (Direction::Download, Phase::Downloading),
        },
    })
}

/// The stage of one journaled local action (always a local application).
fn action_stage(kind: LocalActionKind) -> (wire::ActivityDirection, wire::ActivityPhase) {
    use wire::ActivityDirection as Direction;
    use wire::ActivityPhase as Phase;
    match kind {
        LocalActionKind::CreatePlaceholder
        | LocalActionKind::UpdatePlaceholder
        | LocalActionKind::Hydrate
        | LocalActionKind::SetPin => (Direction::Download, Phase::Downloading),
        LocalActionKind::Rename
        | LocalActionKind::DeletePlaceholder
        | LocalActionKind::Dehydrate
        | LocalActionKind::ConvertToNormal
        | LocalActionKind::Other => (Direction::Metadata, Phase::Downloading),
    }
}

/// The stage of one transfer journal row: the upload payload round or a
/// download range.
fn transfer_stage(direction: TransferDirection) -> (wire::ActivityDirection, wire::ActivityPhase) {
    use wire::ActivityDirection as Direction;
    use wire::ActivityPhase as Phase;
    match direction {
        TransferDirection::Upload => (Direction::Upload, Phase::Uploading),
        TransferDirection::Download => (Direction::Download, Phase::Downloading),
    }
}

/// The stage of one live in-flight request.
fn live_stage(kind: LiveWorkKind) -> (wire::ActivityDirection, wire::ActivityPhase) {
    use wire::ActivityDirection as Direction;
    use wire::ActivityPhase as Phase;
    match kind {
        LiveWorkKind::Fetch => (Direction::Download, Phase::Downloading),
        // Directory population creates metadata only: entries are not bytes.
        LiveWorkKind::DirectoryPopulation => (Direction::Metadata, Phase::Downloading),
    }
}

// ---------------------------------------------------------------------------
// Name evidence
// ---------------------------------------------------------------------------

/// Bounded name-evidence resolution over the item registry of one page.
struct Evidence<'a> {
    account: &'a AccountStore,
    connection: ConnectionId,
    paths: HashMap<ItemId, Option<String>>,
}

impl<'a> Evidence<'a> {
    fn new(account: &'a AccountStore, connection: ConnectionId) -> Self {
        Self {
            account,
            connection,
            paths: HashMap::new(),
        }
    }

    /// The registry relative path of one item (the root's is `""`), `None`
    /// when the registry cannot resolve it. Ancestors are memoized per page
    /// and the walk is depth-bounded; a cyclic/corrupt namespace is an
    /// explicit error.
    async fn display_path(
        &mut self,
        item_id: ItemId,
    ) -> Result<Option<String>, wire::ProtocolError> {
        if let Some(cached) = self.paths.get(&item_id) {
            return Ok(cached.clone());
        }
        // Walk ancestors until a cached/known path or the root is reached.
        let mut chain: Vec<(ItemId, String)> = Vec::new();
        let mut current = item_id;
        // Every loop exit initializes `base` before the post-loop build; the
        // `return Err` paths never reach it, so no initial value is needed.
        let base: Option<String>;
        loop {
            if let Some(cached) = self.paths.get(&current) {
                base = cached.clone();
                break;
            }
            if chain.len() >= MAX_PATH_DEPTH {
                return Err(unavailable_evidence(
                    "persisted item ancestry is unresolvable",
                ));
            }
            let Some(record) = self
                .account
                .item(self.connection, current)
                .await
                .map_err(state_error)?
            else {
                base = None;
                break;
            };
            let name = record.name;
            let parent = record.parent_id;
            chain.push((current, name));
            match parent {
                None => {
                    base = Some(String::new());
                    break;
                }
                Some(parent) => current = parent,
            }
        }
        // Build each path once, deepest ancestor first.
        let mut path = base;
        for (id, name) in chain.iter().rev() {
            path = path.map(|prefix| {
                if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                }
            });
            self.paths.insert(*id, path.clone());
        }
        Ok(path)
    }

    /// The display name of one outbox record: the intent's own name with its
    /// parent's registry path, else the registry path of the item, else the
    /// persisted base item record's name. Missing evidence is an error.
    async fn outbox_name(
        &mut self,
        entry: &OutboxEntry,
        intent: &SyncIntent,
    ) -> Result<(Option<ItemId>, String), wire::ProtocolError> {
        let item_id = entry.item_id.or_else(|| intent_item_id(intent));
        match intent {
            SyncIntent::Create {
                parent_id, name, ..
            }
            | SyncIntent::Move {
                parent_id, name, ..
            }
            | SyncIntent::MoveAndContent {
                parent_id, name, ..
            }
            | SyncIntent::Resolve {
                parent_id, name, ..
            } => {
                if name.is_empty() {
                    return Err(unavailable_evidence("persisted intent has no item name"));
                }
                let parent_prefix = match ItemId::from_uuid(*parent_id).ok() {
                    Some(parent) => self.display_path(parent).await?,
                    None => None,
                };
                let full = match parent_prefix {
                    Some(prefix) if !prefix.is_empty() => format!("{prefix}/{name}"),
                    _ => name.clone(),
                };
                Ok((item_id, full))
            }
            SyncIntent::Content { .. } | SyncIntent::Delete { .. } | SyncIntent::Restore { .. } => {
                if let Some(item_id) = item_id
                    && let Some(path) = self.display_path(item_id).await? {
                        return Ok((Some(item_id), path));
                    }
                if let Some(base) = base_item_name(entry) {
                    return Ok((item_id, base));
                }
                Err(unavailable_evidence(
                    "a persisted outbox record lacks item name evidence",
                ))
            }
        }
    }

    /// The display name of one journaled action: its real target/source path,
    /// else the item registry path. Missing evidence is an error.
    async fn action_name(&mut self, action: &LocalAction) -> Result<String, wire::ProtocolError> {
        for path in [action.target_path.as_deref(), action.source_path.as_deref()] {
            if let Some(text) = relative_path_text(path) {
                return Ok(text);
            }
        }
        if let Some(item_id) = action.item_id
            && let Some(path) = self.display_path(item_id).await? {
                return Ok(path);
            }
        Err(unavailable_evidence(
            "a journaled local action lacks item name evidence",
        ))
    }

    /// The item id and display name of one transfer row: its operation's
    /// intent, else the item bound to its version. Missing evidence is an
    /// error.
    async fn transfer_evidence(
        &mut self,
        transfer: &TransferRecord,
    ) -> Result<(Option<ItemId>, String), wire::ProtocolError> {
        if let Some(operation) = transfer.operation_id
            && let Some(entry) = self
                .account
                .outbox_entry(self.connection, operation)
                .await
                .map_err(state_error)?
                && let Ok(intent) = parse_intent(&entry) {
                    return self.outbox_name(&entry, &intent).await;
                }
        if let Some(version) = transfer.version_id
            && let Some(item) = self
                .account
                .item_for_version(self.connection, version)
                .await
                .map_err(state_error)?
                && let Some(path) = self.display_path(item.item_id).await? {
                    return Ok((Some(item.item_id), path));
                }
        Err(unavailable_evidence(
            "a transfer journal row lacks item name evidence",
        ))
    }

    /// The display name of one live request: its request path hint, else the
    /// item registry path. Missing evidence is an error.
    async fn live_name(&mut self, view: &LiveWorkView) -> Result<String, wire::ProtocolError> {
        if let Some(hint) = view.path_hint.as_deref()
            && !hint.is_empty() {
                return Ok(hint.replace('\\', "/"));
            }
        if let Some(item_id) = view.item_id
            && let Some(path) = self.display_path(item_id).await? {
                return Ok(path);
            }
        Err(unavailable_evidence(
            "a live request lacks item name evidence",
        ))
    }
}

/// The item id of a stored intent, without the panicking convenience accessor.
fn intent_item_id(intent: &SyncIntent) -> Option<ItemId> {
    let raw = match intent {
        SyncIntent::Create { item_id, .. }
        | SyncIntent::Content { item_id, .. }
        | SyncIntent::Move { item_id, .. }
        | SyncIntent::MoveAndContent { item_id, .. }
        | SyncIntent::Delete { item_id }
        | SyncIntent::Restore { item_id, .. }
        | SyncIntent::Resolve { item_id, .. } => *item_id,
    };
    ItemId::from_uuid(raw).ok()
}

/// The persisted base item record's own name, when the row carried one.
fn base_item_name(entry: &OutboxEntry) -> Option<String> {
    let bytes = entry.base_json.as_ref()?.as_bytes();
    let record = format::from_item_record_bytes(bytes).ok()?;
    (!record.name.is_empty()).then_some(record.name)
}

/// A journaled relative path as a portable display path (always `/`
/// separators); non-UTF-8 or empty paths are unusable evidence.
fn relative_path_text(path: Option<&Path>) -> Option<String> {
    let text = path?.to_str()?;
    let text = text.replace('\\', "/");
    (!text.is_empty()).then_some(text)
}

// ---------------------------------------------------------------------------
// Per-source projection
// ---------------------------------------------------------------------------

/// One fetched work row with its merged-order key.
struct Keyed {
    key: (u64, u8, Uuid),
    work: Work,
}

enum Work {
    Outbox(OutboxWorkRow),
    Action(ActionWorkRow),
    Transfer(TransferWorkRow),
    Live(LiveWorkView),
}

fn outbox_bytes_total(
    entry: &OutboxEntry,
    intent: &SyncIntent,
    snapshot_size: Option<u64>,
) -> Option<u64> {
    if let Some(object) = &entry.object_ref {
        return Some(object.size);
    }
    if let SyncIntent::Restore { object, .. } | SyncIntent::Resolve { object, .. } = intent {
        return Some(object.size);
    }
    if let Some(size) = snapshot_size {
        return Some(size);
    }
    match change_class(intent) {
        // Metadata-only work moves no content: zero is a known total.
        ChangeClass::Create | ChangeClass::Move | ChangeClass::Delete => Some(0),
        // A content change before capture has no known size yet.
        _ => None,
    }
}

/// Real progress of one content upload, straight from the actual upload
/// path's own durable evidence, split the way the wire carries it:
///
/// * `durable` is real bytes at rest only: a bound `object_ref` proves this
///   operation's payload reached its key, and the payload journal's CAS
///   checkpoint ([`crate::sync::outbox::PayloadCheckpoints::durable_completed_bytes`])
///   proves its verified size durably uploaded. The ingestion checkpoint and
///   the processing estimate prove movement, never durability — a blocked or
///   rejected CAS commit completes at 0.
/// * `send` is the processing estimate the upload path observed
///   ([`crate::sync::outbox::PayloadCheckpoints::send_progress_bytes`]),
///   carried through unchanged — including its absence. It is never
///   manufactured from a bound object's size or a checkpoint's size: a
///   capture-only journal or a bound payload without a journal report no
///   estimate at all rather than a fabricated zero.
///
/// The planned capture size, `logical_bytes` and `wire_bytes` are never read
/// here — a plan is not progress and wire traffic is not logical content.
async fn upload_progress(
    evidence: &Evidence<'_>,
    entry: &OutboxEntry,
    intent: &SyncIntent,
) -> Result<(u64, Option<u64>), wire::ProtocolError> {
    let mut durable = entry
        .object_ref
        .as_ref()
        .map(|object| object.size)
        .unwrap_or(0);
    let mut send = None;
    if entry.object_ref.is_none() && change_class(intent) == ChangeClass::ContentUpload {
        match load_journal(evidence.account, evidence.connection, entry.operation_id).await {
            Ok(journal) => {
                durable = durable.max(journal.durable_completed_bytes());
                send = journal.send_progress_bytes();
            }
            // A state failure is explicit; a journal document that is not
            // valid journal JSON proves no movement and stays at 0.
            Err(PublishError::State(error)) => return Err(state_error(error)),
            Err(_) => {}
        }
    }
    Ok((durable, send))
}

/// The progress one upload journal row proves from its own durable document.
/// Same evidence rules as [`upload_progress`]: real bytes at rest and the
/// separate observed processing estimate, unchanged.
fn journal_progress(transfer: &TransferRecord) -> (u64, Option<u64>) {
    transfer
        .sdk_resume_json
        .as_ref()
        .and_then(|value| parse_journal_document(value.clone()).ok())
        .map(|(journal, _, _, _)| {
            (
                journal.durable_completed_bytes(),
                journal.send_progress_bytes(),
            )
        })
        .unwrap_or((0, None))
}

async fn project_outbox(
    evidence: &mut Evidence<'_>,
    row: &OutboxWorkRow,
) -> Result<wire::ActivityRecord, wire::ProtocolError> {
    let entry = &row.entry;
    let intent = parse_intent(entry)
        .map_err(|_| unavailable_evidence("a persisted outbox intent is not valid intent JSON"))?;
    let class = change_class(&intent);
    let snapshot = match entry.snapshot_id {
        Some(snapshot_id) => evidence
            .account
            .snapshot(evidence.connection, snapshot_id)
            .await
            .map_err(state_error)?,
        None => None,
    };
    let (item_id, item_name) = evidence.outbox_name(entry, &intent).await?;
    let mut stage = outbox_stage(
        class,
        entry.state,
        snapshot.as_ref().map(|record| record.status),
        entry.object_ref.is_some(),
    )?;
    // Real progress of the record's content upload, durable and send split.
    // The local-application half has no counter and reports 0 with no send
    // estimate — the upload's numbers are never relabeled as download
    // progress.
    let (bytes_completed, send_progress_bytes) = if stage.1 == wire::ActivityPhase::Downloading {
        (0, None)
    } else {
        upload_progress(evidence, entry, &intent).await?
    };
    let failure = evidence
        .account
        .work_error(
            evidence.connection,
            WorkErrorKind::Outbox,
            *entry.operation_id.as_uuid(),
        )
        .await
        .map_err(state_error)?;
    let last_error = match failure {
        Some(row) => {
            stage = (stage.0, wire::ActivityPhase::Failed);
            Some(work_error_object(&row))
        }
        None => {
            // A row parked on a real user/auth action must carry its failure
            // classification; without one the projection cannot describe why
            // the work is stuck and fails closed instead of inventing one.
            if matches!(
                entry.retry_class,
                RetryClass::NeedsUser | RetryClass::NeedsAuth
            ) {
                return Err(unavailable_evidence(
                    "a parked outbox record has no recorded failure classification",
                ));
            }
            None
        }
    };
    Ok(wire::ActivityRecord {
        activity_id: durable_activity_id(
            evidence.connection,
            "outbox",
            *entry.operation_id.as_uuid(),
        ),
        connection_id: *evidence.connection.as_uuid(),
        item_id: item_id.map(|id| *id.as_uuid()),
        item_name,
        direction: stage.0,
        phase: stage.1,
        // Real completed bytes at rest from the actual upload path; a plan
        // or a live estimate is never presented as completed progress.
        bytes_completed,
        bytes_total: outbox_bytes_total(entry, &intent, snapshot.and_then(|record| record.size)),
        send_progress_bytes,
        started_at: activity_timestamp(row.created_at_ms)?,
        last_error,
    })
}

async fn project_action(
    evidence: &mut Evidence<'_>,
    row: &ActionWorkRow,
) -> Result<wire::ActivityRecord, wire::ProtocolError> {
    let action = &row.action;
    let item_name = evidence.action_name(action).await?;
    let mut stage = action_stage(action.kind);
    let failure = evidence
        .account
        .work_error(
            evidence.connection,
            WorkErrorKind::Action,
            *action.action_id.as_uuid(),
        )
        .await
        .map_err(state_error)?;
    if matches!(action.state, LocalActionState::Failed) && failure.is_none() {
        return Err(unavailable_evidence(
            "a failed local action has no recorded failure classification",
        ));
    }
    let last_error = failure.map(|row| {
        stage = (stage.0, wire::ActivityPhase::Failed);
        work_error_object(&row)
    });
    let bytes_total = match action.kind {
        // Content application has no size evidence in the action row.
        LocalActionKind::CreatePlaceholder
        | LocalActionKind::UpdatePlaceholder
        | LocalActionKind::Hydrate
        | LocalActionKind::SetPin => None,
        // Metadata-only application moves no content.
        _ => Some(0),
    };
    Ok(wire::ActivityRecord {
        activity_id: durable_activity_id(
            evidence.connection,
            "action",
            *action.action_id.as_uuid(),
        ),
        connection_id: *evidence.connection.as_uuid(),
        item_id: action.item_id.map(|id| *id.as_uuid()),
        item_name,
        direction: stage.0,
        phase: stage.1,
        bytes_completed: 0,
        bytes_total,
        // Local application moves no payload: no send estimate exists.
        send_progress_bytes: None,
        started_at: activity_timestamp(row.created_at_ms)?,
        last_error,
    })
}

async fn project_transfer(
    evidence: &mut Evidence<'_>,
    row: &TransferWorkRow,
) -> Result<wire::ActivityRecord, wire::ProtocolError> {
    let transfer = &row.transfer;
    let (item_id, item_name) = evidence.transfer_evidence(transfer).await?;
    let mut stage = transfer_stage(transfer.direction);
    let failure = evidence
        .account
        .work_error(
            evidence.connection,
            WorkErrorKind::Transfer,
            *transfer.transfer_id.as_uuid(),
        )
        .await
        .map_err(state_error)?;
    if matches!(transfer.state, TransferState::Failed) && failure.is_none() {
        return Err(unavailable_evidence(
            "a failed transfer journal row has no recorded failure classification",
        ));
    }
    let last_error = failure.map(|row| {
        stage = (stage.0, wire::ActivityPhase::Failed);
        work_error_object(&row)
    });
    // A range transfer has an exact span (`range_end` is exclusive); the
    // payload upload journal carries its planned logical size as its total.
    // Real progress is split the way the wire carries it: durable bytes at
    // rest (the upload journal's CAS checkpoint or nothing — `wire_bytes`
    // counts wire bytes and `logical_bytes` is the plan, neither is
    // completed progress) and the journal's separate send/processing
    // estimate. A download range has no counter at all and reports 0 with no
    // estimate rather than an invented one.
    let bytes_total = match (transfer.range_start, transfer.range_end) {
        (Some(start), Some(end)) => Some(end.saturating_sub(start)),
        _ if transfer.logical_bytes > 0 => Some(transfer.logical_bytes),
        _ => None,
    };
    let (bytes_completed, send_progress_bytes) = match transfer.direction {
        TransferDirection::Upload => journal_progress(transfer),
        TransferDirection::Download => (0, None),
    };
    Ok(wire::ActivityRecord {
        activity_id: durable_activity_id(
            evidence.connection,
            "transfer",
            *transfer.transfer_id.as_uuid(),
        ),
        connection_id: *evidence.connection.as_uuid(),
        item_id: item_id.map(|id| *id.as_uuid()),
        item_name,
        direction: stage.0,
        phase: stage.1,
        bytes_completed,
        bytes_total,
        send_progress_bytes,
        started_at: activity_timestamp(row.created_at_ms)?,
        last_error,
    })
}

async fn project_live(
    evidence: &mut Evidence<'_>,
    view: &LiveWorkView,
) -> Result<wire::ActivityRecord, wire::ProtocolError> {
    let item_name = evidence.live_name(view).await?;
    let stage = live_stage(view.kind);
    let (bytes_total, bytes_completed) = match view.kind {
        // Real delivered-bytes counter, real planned span length.
        LiveWorkKind::Fetch => (view.total_bytes, view.completed_bytes),
        // Directory entries are not bytes.
        LiveWorkKind::DirectoryPopulation => (None, 0),
    };
    Ok(wire::ActivityRecord {
        activity_id: view.activity_id,
        connection_id: *evidence.connection.as_uuid(),
        item_id: view.item_id.map(|id| *id.as_uuid()),
        item_name,
        direction: stage.0,
        phase: stage.1,
        bytes_completed,
        bytes_total,
        // Hydration delivers bytes at rest as it goes: no separate send
        // estimate exists.
        send_progress_bytes: None,
        started_at: activity_timestamp(view.started_unix_ms)?,
        last_error: None,
    })
}

async fn project_work(
    evidence: &mut Evidence<'_>,
    work: &Work,
) -> Result<wire::ActivityRecord, wire::ProtocolError> {
    match work {
        Work::Outbox(row) => project_outbox(evidence, row).await,
        Work::Action(row) => project_action(evidence, row).await,
        Work::Transfer(row) => project_transfer(evidence, row).await,
        Work::Live(view) => project_live(evidence, view).await,
    }
}

// ---------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------

impl Provider {
    /// One bounded page of the connection's real unfinished work, in stable
    /// `(unix ms, source rank, work UUID)` order. Read-only: no durable work,
    /// no live span and no remote state is touched or mutated.
    pub(crate) async fn list_activity(
        &self,
        request: wire::ListActivityRequest,
    ) -> Result<wire::ListActivityResult, wire::ProtocolError> {
        if !(1..=wire::MAX_PAGE_LIMIT).contains(&request.limit) {
            return Err(invalid("Activity page size must be between 1 and 200"));
        }
        let profile = self.current_account()?;
        let connection = ConnectionId::from_uuid(request.connection_id)
            .map_err(|_| invalid("A nonzero connection identifier is required"))?;
        // The same authorization boundary as `list_conflicts`: the connection
        // must be registered for the signed-in account.
        self.state
            .reconcile_connections()
            .await
            .map_err(state_error)?
            .into_iter()
            .find(|record| {
                record.connection_id == connection && record.account_key == profile.account_key
            })
            .ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::NotFound,
                    "The connection does not exist for this account",
                )
            })?;
        // A cursor is bound to the connection that produced it; foreign and
        // malformed cursors are rejected before any listing happens.
        let position = request
            .cursor
            .as_deref()
            .map(|text| decode_cursor(text, connection))
            .transpose()?;
        let account = self
            .state
            .open_account(profile.account_key)
            .await
            .map_err(state_error)?;

        // Each source answers at most `limit + 1` rows strictly after its
        // rank-adjusted position; nothing is ever scanned from an offset.
        let mut pool: Vec<Keyed> = Vec::new();
        let rows = account
            .list_outbox_rows(
                connection,
                state_after(position.as_ref(), RANK_OUTBOX),
                request.limit,
            )
            .await
            .map_err(state_error)?;
        for row in rows {
            pool.push(Keyed {
                key: (
                    row.created_at_ms,
                    RANK_OUTBOX,
                    *row.entry.operation_id.as_uuid(),
                ),
                work: Work::Outbox(row),
            });
        }
        let rows = account
            .list_action_rows(
                connection,
                state_after(position.as_ref(), RANK_ACTION),
                request.limit,
            )
            .await
            .map_err(state_error)?;
        for row in rows {
            pool.push(Keyed {
                key: (
                    row.created_at_ms,
                    RANK_ACTION,
                    *row.action.action_id.as_uuid(),
                ),
                work: Work::Action(row),
            });
        }
        if let Some(engine) = &self.engine {
            // No engine means no live spans — never a claim of durable idle.
            for view in engine.activity_registry().snapshot(
                connection,
                source_after(position.as_ref(), RANK_LIVE),
                request.limit,
            ) {
                pool.push(Keyed {
                    key: (view.started_unix_ms, RANK_LIVE, view.activity_id),
                    work: Work::Live(view),
                });
            }
        }
        // One content upload is one piece of work and projects one record:
        // while its operation's outbox entry is unfinished, the payload
        // journal row is that entry's own upload journal and is consolidated
        // into the outbox record instead of surfacing as a companion row at
        // zero progress. The state query applies that exclusion before its
        // `limit + 1` probe (see `list_projectable_transfer_rows`), so the
        // window is filled by projectable rows, no per-row owner lookups
        // happen, and consolidated companion journals can neither occupy the
        // window and starve a later independent transfer out of the merged
        // page, nor be rescanned page after page: the scan is capped at the
        // merged page boundary the other sources already prove (below). A
        // journal row whose operation already finished is real leftover work
        // and projects itself.
        let until = transfer_lookahead_bound(&pool, request.limit);
        let rows = account
            .list_projectable_transfer_rows(
                connection,
                state_after(position.as_ref(), RANK_TRANSFER),
                until,
                request.limit,
            )
            .await
            .map_err(state_error)?;
        for row in rows {
            pool.push(Keyed {
                key: (
                    row.created_at_ms,
                    RANK_TRANSFER,
                    *row.transfer.transfer_id.as_uuid(),
                ),
                work: Work::Transfer(row),
            });
        }
        pool.sort_unstable_by_key(|left| left.key);

        // Project only the page: name and error lookups are bounded to the
        // records actually returned. Frame size stops the page before the
        // response could exceed the codec bound.
        let mut evidence = Evidence::new(&account, connection);
        let mut items = Vec::new();
        let mut used = 0usize;
        let mut last: Option<(u64, u8, Uuid)> = None;
        for (index, row) in pool.iter().enumerate() {
            // The live send/processing estimate is opt-in per request: only
            // an opted-in page (`include_send_progress`, sent only to a
            // provider that advertised `activity_send_progress`) carries the
            // member, so old strict decoders keep reading this provider.
            // Unsolicited `activity_changed` payloads never opt in and never
            // carry it.
            let mut record = project_work(&mut evidence, &row.work).await?;
            if request.include_send_progress != Some(true) {
                record.send_progress_bytes = None;
            }
            let size = serde_json::to_vec(&record).map_err(|_| internal())?.len() + 1;
            if used + size > ITEMS_BUDGET_BYTES {
                if index == 0 {
                    return Err(error(
                        wire::ProtocolErrorCode::FrameTooLarge,
                        "One activity record cannot fit in a bounded response frame",
                    ));
                }
                break;
            }
            used += size;
            last = Some(row.key);
            items.push(record);
            if items.len() as u32 >= request.limit {
                break;
            }
        }
        // The pool held up to `limit + 1` rows per source (the transfer
        // source's rows are already the projectable ones): any unprojected
        // row proves another page exists, and a source that answered with
        // fewer rows answered completely. An empty first page is therefore
        // the proof of idle, not an early return.
        let more = items.len() < pool.len();
        let next_cursor = match (more, last) {
            (true, Some((created_at_ms, rank, work_id))) => Some(encode_cursor(
                connection,
                &ActivityPosition {
                    created_at_ms,
                    rank,
                    work_id,
                },
            )),
            _ => None,
        };
        Ok(wire::ListActivityResult { items, next_cursor })
    }
}

// ---------------------------------------------------------------------------
// Regression tests: cursor, stages, missing evidence and error projection.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use hfdrive_core::ids::{
        ActionId, CommitId, DeviceId, OperationId, SnapshotId, TransferId, UploadId, VersionId,
        WorkspaceId,
    };
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, ByteRange, DriveBinding, Namespace, ObjectRef,
        OrdinaryPath, OwnerId, OwnerKind, PayloadKey, RemotePrefix, Sha256Digest, StableSnapshot,
        XetFileId,
    };
    use hfdrive_hf::{CasCommitCheckpoint, IngestionCheckpoint, RangeCache};
    use hfdrive_publication::MetadataRecord;
    use hfdrive_publication::ancestry::AncestryCursor;
    use hfdrive_publication::coordinator::{
        InitOutcome, PublicationCandidate, PublishResult, UncertainResolution,
    };
    use hfdrive_state::{
        AccountRecord, AccountStatus, ConnectionMode, CredentialRef, ItemRecord, OutboxTransition,
    };
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use tokio_util::sync::CancellationToken;

    use crate::sync::ordinary_remote::{
        OrdinaryCursor, OrdinaryGuard, OrdinaryListing, OrdinaryObject, OrdinaryWriteOutcome,
        SyncRecord,
    };
    use crate::sync::remote::{RemoteError, RemoteHead, RemoteOps, UploadProgress};
    use crate::sync::test_support::{UnusedEvents, UnusedOrdinaryRead, UnusedReader};

    // ---- cursor contract ------------------------------------------

    #[test]
    fn cursor_round_trips_and_binds_to_the_connection() {
        let connection = ConnectionId::new();
        let position = ActivityPosition {
            created_at_ms: 1_700_000_000_123,
            rank: RANK_TRANSFER,
            work_id: Uuid::new_v4(),
        };
        let encoded = encode_cursor(connection, &position);
        assert_eq!(decode_cursor(&encoded, connection).unwrap(), position);

        // Positions are pure ordered positions: the sentinel UUIDs survive a
        // round trip, and a cursor keeps working after its row is deleted.
        for work_id in [Uuid::nil(), MAX_UUID] {
            let sentinel = ActivityPosition {
                work_id,
                ..position
            };
            let encoded = encode_cursor(connection, &sentinel);
            assert_eq!(decode_cursor(&encoded, connection).unwrap(), sentinel);
        }

        // Foreign and malformed cursors are rejected, never reinterpreted.
        let other = ConnectionId::new();
        assert_eq!(
            decode_cursor(&encoded, other).unwrap_err().code,
            wire::ProtocolErrorCode::InvalidRequest
        );
        let simple = Uuid::new_v4();
        for bad in [
            String::new(),
            "conflicts-v1:x:0".to_owned(),
            format!("{CURSOR_PREFIX}:{connection}"),
            format!(
                "{CURSOR_PREFIX}:{connection}:not-a-number:0:{}",
                position.work_id
            ),
            format!("{CURSOR_PREFIX}:{connection}:1:4:{}", position.work_id),
            format!("{CURSOR_PREFIX}:{connection}:1:{}:not-a-uuid", RANK_LIVE),
            format!(
                "{CURSOR_PREFIX}:{connection}:1:{}:{}",
                RANK_LIVE,
                simple.simple()
            ),
            format!(
                "{CURSOR_PREFIX}:{connection}:1:{}:{}:extra",
                RANK_LIVE, position.work_id
            ),
            format!(
                "{CURSOR_PREFIX}:{connection}:99999999999999999999:{}:{}",
                RANK_LIVE, position.work_id
            ),
        ] {
            assert!(
                decode_cursor(&bad, connection).is_err(),
                "cursor must be rejected: {bad}"
            );
        }
    }

    #[test]
    fn derived_positions_use_nil_and_max_sentinels_per_rank() {
        let position = ActivityPosition {
            created_at_ms: 42,
            rank: RANK_TRANSFER,
            work_id: Uuid::new_v4(),
        };
        // Same rank: strictly after the exact UUID.
        assert_eq!(
            source_after(Some(&position), RANK_TRANSFER),
            Some((42, position.work_id))
        );
        // Lower rank: exclude the whole equal timestamp.
        assert_eq!(
            source_after(Some(&position), RANK_OUTBOX),
            Some((42, MAX_UUID))
        );
        assert_eq!(
            source_after(Some(&position), RANK_ACTION),
            Some((42, MAX_UUID))
        );
        // Higher rank: include every nonzero equal-time record.
        assert_eq!(
            source_after(Some(&position), RANK_LIVE),
            Some((42, Uuid::nil()))
        );
        // No cursor: the beginning of the stream (the only idle proof).
        assert_eq!(source_after(None, RANK_OUTBOX), None);
        assert_eq!(
            state_after(Some(&position), RANK_OUTBOX),
            Some(WorkPageCursor {
                created_at_ms: 42,
                work_id: MAX_UUID
            })
        );
    }

    #[test]
    fn durable_activity_ids_are_distinct_across_sources() {
        let connection = ConnectionId::new();
        let work = Uuid::new_v4();
        let outbox = durable_activity_id(connection, "outbox", work);
        let transfer = durable_activity_id(connection, "transfer", work);
        assert_ne!(
            outbox, transfer,
            "an upload journal shares its work id with its operation"
        );
        assert_eq!(
            outbox,
            durable_activity_id(connection, "outbox", work),
            "stable across calls"
        );
    }

    // ---- start-time provenance ------------------------------------

    #[test]
    fn started_at_requires_real_time_and_formats_canonically() {
        assert!(
            activity_timestamp(0).is_err(),
            "0 is unavailable evidence, never an epoch placeholder"
        );
        assert_eq!(activity_timestamp(1_000).unwrap(), "1970-01-01T00:00:01Z");
        assert_eq!(
            activity_timestamp(86_400_000).unwrap(),
            "1970-01-02T00:00:00Z"
        );
        assert!(is_canonical_timestamp(
            &activity_timestamp(1_700_000_000_000).unwrap()
        ));
    }

    // ---- error projection -----------------------------------------

    #[test]
    fn work_error_projection_preserves_classified_codes() {
        let connection = ConnectionId::new();
        let classified = WorkErrorRow {
            connection_id: connection,
            kind: WorkErrorKind::Outbox,
            work_id: Uuid::new_v4(),
            error_code: "needs_sign_in".to_owned(),
            error_detail: "the access token was rejected".to_owned(),
            updated_at_ms: 5_000,
        };
        let projected = work_error_object(&classified);
        assert_eq!(projected.code, wire::ProtocolErrorCode::NeedsSignIn);
        assert_eq!(projected.message, "the access token was rejected");

        let mechanical = WorkErrorRow {
            error_code: "capture_failed".to_owned(),
            error_detail: "the source could not be opened".to_owned(),
            ..classified
        };
        let projected = work_error_object(&mechanical);
        assert_eq!(projected.code, wire::ProtocolErrorCode::Internal);
        assert_eq!(
            projected.message,
            "capture_failed: the source could not be opened"
        );

        let empty = WorkErrorRow {
            error_detail: String::new(),
            ..mechanical
        };
        assert_eq!(work_error_object(&empty).message, "capture_failed");
    }

    // ---- stage tables ---------------------------------------------

    #[test]
    fn outbox_stage_matches_the_lifecycle_contract() {
        use wire::ActivityDirection as Direction;
        use wire::ActivityPhase as Phase;
        let content = ChangeClass::ContentUpload;
        // Observed content without capture -> observed.
        assert_eq!(
            outbox_stage(content, OutboxState::Observed, None, false).unwrap(),
            (Direction::Upload, Phase::Observed)
        );
        // Bound capturing snapshot -> snapshot.
        assert_eq!(
            outbox_stage(
                content,
                OutboxState::Observed,
                Some(SnapshotStatus::Capturing),
                false
            )
            .unwrap(),
            (Direction::Upload, Phase::Snapshot)
        );
        // Staged capture / payload round -> uploading.
        assert_eq!(
            outbox_stage(
                content,
                OutboxState::Observed,
                Some(SnapshotStatus::Ready),
                false
            )
            .unwrap(),
            (Direction::Upload, Phase::Uploading)
        );
        assert_eq!(
            outbox_stage(
                content,
                OutboxState::SnapshotReady,
                Some(SnapshotStatus::Ready),
                false
            )
            .unwrap(),
            (Direction::Upload, Phase::Uploading)
        );
        assert_eq!(
            outbox_stage(content, OutboxState::PayloadReady, None, true).unwrap(),
            (Direction::Upload, Phase::Uploading)
        );
        // Rebased payload binding: publication is what remains.
        assert_eq!(
            outbox_stage(
                content,
                OutboxState::Observed,
                Some(SnapshotStatus::Released),
                true
            )
            .unwrap(),
            (Direction::Upload, Phase::Publishing)
        );
        // Candidate persisted / uncertain write -> publishing.
        assert_eq!(
            outbox_stage(content, OutboxState::MetadataReady, None, true).unwrap(),
            (Direction::Upload, Phase::Publishing)
        );
        assert_eq!(
            outbox_stage(content, OutboxState::PublishUnknown, None, true).unwrap(),
            (Direction::Upload, Phase::Publishing)
        );
        // Local application: create/update/hydrate -> downloading with a
        // download direction, rename/delete -> metadata direction.
        assert_eq!(
            outbox_stage(content, OutboxState::Published, None, true).unwrap(),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            outbox_stage(
                ChangeClass::Create,
                OutboxState::LocalApplyPending,
                None,
                false
            )
            .unwrap(),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            outbox_stage(
                ChangeClass::Move,
                OutboxState::LocalApplyPending,
                None,
                false
            )
            .unwrap(),
            (Direction::Metadata, Phase::Downloading)
        );
        assert_eq!(
            outbox_stage(ChangeClass::Delete, OutboxState::Published, None, false).unwrap(),
            (Direction::Metadata, Phase::Downloading)
        );
        // Metadata-only publication keeps its metadata direction.
        assert_eq!(
            outbox_stage(ChangeClass::Move, OutboxState::MetadataReady, None, false).unwrap(),
            (Direction::Metadata, Phase::Publishing)
        );
        assert_eq!(
            outbox_stage(ChangeClass::Move, OutboxState::Observed, None, false).unwrap(),
            (Direction::Metadata, Phase::Observed)
        );
        // A finished record never reaches the unfinished listing.
        assert!(outbox_stage(content, OutboxState::Complete, None, true).is_err());
    }

    #[test]
    fn action_transfer_and_live_stage_tables() {
        use wire::ActivityDirection as Direction;
        use wire::ActivityPhase as Phase;
        assert_eq!(
            action_stage(LocalActionKind::Hydrate),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            action_stage(LocalActionKind::CreatePlaceholder),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            action_stage(LocalActionKind::Rename),
            (Direction::Metadata, Phase::Downloading)
        );
        assert_eq!(
            action_stage(LocalActionKind::DeletePlaceholder),
            (Direction::Metadata, Phase::Downloading)
        );
        assert_eq!(
            transfer_stage(TransferDirection::Upload),
            (Direction::Upload, Phase::Uploading)
        );
        assert_eq!(
            transfer_stage(TransferDirection::Download),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            live_stage(LiveWorkKind::Fetch),
            (Direction::Download, Phase::Downloading)
        );
        assert_eq!(
            live_stage(LiveWorkKind::DirectoryPopulation),
            (Direction::Metadata, Phase::Downloading)
        );
    }

    // ---- endpoint regressions -------------------------------------

    fn fixture_account_key() -> hfdrive_core::ids::AccountKey {
        hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "activity-fixture-subject",
        )
    }

    fn drive_binding(account_key: hfdrive_core::ids::AccountKey) -> DriveBinding {
        DriveBinding {
            account_key,
            bucket: BucketBinding {
                bucket_id: BucketId::new("bucket-01".to_owned()).unwrap(),
                bucket_name: BucketName::new("activity-fixture".to_owned()).unwrap(),
                owner_id: OwnerId::new("owner-01".to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                owner_namespace: Namespace::new("fixture-person".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
            workspace_id: WorkspaceId::new(),
        }
    }

    async fn record_account(
        provider: &Provider,
        account_key: hfdrive_core::ids::AccountKey,
        subject: &str,
    ) {
        provider
            .state
            .record_account(AccountRecord {
                account_key,
                issuer: "https://huggingface.co".to_owned(),
                subject: subject.to_owned(),
                namespace: "fixture-person".to_owned(),
                credential_ref: CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: AccountStatus::Active,
            })
            .await
            .unwrap();
    }

    /// Signs a fixture identity in through the real protected credential
    /// record and registers one real connection through the setup journal.
    async fn signed_in_provider() -> (Provider, ConnectionId, hfdrive_core::ids::AccountKey) {
        let provider = Provider::new(hfdrive_protocol::StatusSnapshot {
            sequence: 0,
            account: Default::default(),
            connections: Vec::new(),
        });
        let account_key = fixture_account_key();
        let store = hfdrive_auth::AccountCredentialStore::open(
            provider.paths.account(account_key).credentials(),
            account_key,
        )
        .unwrap();
        store
            .save(&hfdrive_auth::CredentialEnvelope {
                schema: hfdrive_auth::store::ENVELOPE_SCHEMA,
                issuer: "https://huggingface.co".to_owned(),
                subject: "activity-fixture-subject".to_owned(),
                namespace: "fixture-person".to_owned(),
                avatar_url: None,
                orgs: Vec::new(),
                granted_scopes: Some(vec!["openid".to_owned(), "profile".to_owned()]),
                covered_purpose: hfdrive_auth::LoginPurpose::WriteStorage,
                login_flow: hfdrive_auth::LoginFlow::Pkce,
                generation: 1,
                authorization_epoch: 1,
                lifetime_secs: 3_600,
                expires_at: 4_000_000_000,
                access_token: "HFDRIVE-MARKER-SECRET-do-not-render".to_owned(),
                refresh_token: Some("HFDRIVE-MARKER-REFRESH-do-not-render".to_owned()),
            })
            .unwrap();
        provider.auth.restore_account(account_key).unwrap();
        record_account(&provider, account_key, "activity-fixture-subject").await;
        let connection = register_connection(&provider, account_key).await;
        (provider, connection, account_key)
    }

    async fn register_connection(
        provider: &Provider,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> ConnectionId {
        // Setup journal methods live on the control-level store; work rows
        // and items live on the account-level store.
        let setup = provider
            .state
            .reserve_setup(hfdrive_state::SetupDraft {
                operation_id: OperationId::new(),
                account_key,
                binding: drive_binding(account_key),
                initialize: false,
            })
            .await
            .unwrap();
        provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({"fixture": true}),
                std::env::temp_dir()
                    .join(format!("hfdrive-activity-fixture-{}", setup.connection_id)),
                ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        provider.state.finalize_setup(setup.setup_id).await.unwrap();
        setup.connection_id
    }

    fn intent_create(item_id: ItemId, parent_id: ItemId, name: &str) -> SyncIntent {
        SyncIntent::Create {
            item_id: *item_id.as_uuid(),
            parent_id: *parent_id.as_uuid(),
            name: name.to_owned(),
            kind: crate::sync::outbox::IntentKind::File,
            content: Some(crate::sync::outbox::PendingContent {
                upload_id: Uuid::new_v4(),
                version_id: Uuid::new_v4(),
                modified_at: "2026-01-01T00:00:00Z".to_owned(),
            }),
        }
    }

    fn registry_item(
        connection: ConnectionId,
        item_id: ItemId,
        parent_id: Option<ItemId>,
        name: &str,
    ) -> ItemRecord {
        ItemRecord {
            connection_id: connection,
            item_id,
            parent_id,
            name: name.to_owned(),
            name_key: name.to_owned(),
            kind: hfdrive_state::ItemKind::Directory,
            revision: OperationId::new(),
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({}),
        }
    }

    fn request(
        connection: ConnectionId,
        cursor: Option<String>,
        limit: u32,
    ) -> wire::ListActivityRequest {
        wire::ListActivityRequest {
            connection_id: *connection.as_uuid(),
            cursor,
            limit,
            // The default shape every old client sends: no send estimates.
            include_send_progress: None,
        }
    }

    /// The same page with the send/processing estimates opted in (a client
    /// sends this only after the provider advertised `activity_send_progress`).
    fn request_with_send(
        connection: ConnectionId,
        cursor: Option<String>,
        limit: u32,
    ) -> wire::ListActivityRequest {
        wire::ListActivityRequest {
            include_send_progress: Some(true),
            ..request(connection, cursor, limit)
        }
    }

    #[tokio::test]
    async fn endpoint_lists_real_work_from_every_durable_source_and_proves_idle_first_page() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        let docs = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        account
            .upsert_item(registry_item(connection, docs, Some(root), "docs"))
            .await
            .unwrap();

        // One real outbox intent with a real relative name path.
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(docs),
            None,
            None,
            1,
            &intent_create(ItemId::new(), docs, "hello.txt"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();

        // One real journaled local action.
        account
            .record_local_action(LocalAction {
                connection_id: connection,
                action_id: ActionId::new(),
                item_id: Some(docs),
                kind: LocalActionKind::Rename,
                expected_file_id: None,
                expected_generation: None,
                expected_usn: None,
                old_version: None,
                new_version: None,
                source_path: Some(Path::new("docs/old.txt").to_owned()),
                target_path: Some(Path::new("docs/new.txt").to_owned()),
                recovery_path: None,
                state: LocalActionState::Pending,
            })
            .await
            .unwrap();

        // One real transfer journal row, named through its bound version.
        let version = VersionId::new();
        let data = ItemId::new();
        let mut data_item = registry_item(connection, data, Some(docs), "data.bin");
        data_item.kind = hfdrive_state::ItemKind::File;
        data_item.content_version_id = Some(version);
        account.upsert_item(data_item).await.unwrap();
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: TransferId::new(),
                operation_id: None,
                direction: TransferDirection::Download,
                version_id: Some(version),
                range_start: Some(4_096),
                range_end: Some(8_192),
                state: TransferState::InProgress,
                sdk_resume_json: None,
                logical_bytes: 0,
                wire_bytes: 0,
            })
            .await
            .unwrap();

        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert!(page.next_cursor.is_none());
        assert_eq!(page.items.len(), 3, "no source may be silently skipped");
        let names = page
            .items
            .iter()
            .map(|record| record.item_name.as_str())
            .collect::<Vec<_>>();
        assert!(
            names.contains(&"docs/hello.txt"),
            "real relative path, got {names:?}"
        );
        assert!(
            names.contains(&"docs/new.txt"),
            "real action path, got {names:?}"
        );
        assert!(
            names.contains(&"docs/data.bin"),
            "real version-bound name, got {names:?}"
        );
        // The range transfer reports its exact span, not an invented total.
        let transfer = page
            .items
            .iter()
            .find(|record| record.item_name == "docs/data.bin")
            .unwrap();
        assert_eq!(transfer.bytes_total, Some(4_096));
        assert_eq!(transfer.bytes_completed, 0);
        // No internal object keys and no credential material may leak.
        let rendered = serde_json::to_string(&page.items).unwrap();
        assert!(!rendered.contains("objects/"));
        assert!(!rendered.contains("HFDRIVE-MARKER"));
        // Non-upload work carries no send estimate: the optional member is
        // omitted, never emitted as a zero or null claim.
        assert!(!rendered.contains("send_progress_bytes"));
        for record in &page.items {
            assert!(
                is_canonical_timestamp(&record.started_at),
                "{}",
                record.started_at
            );
            assert_ne!(
                record.started_at, "1970-01-01T00:00:00Z",
                "never an epoch placeholder"
            );
        }

        // A terminal empty first page (no cursor) is the proof of idle.
        let idle_connection = register_connection(&provider, account_key).await;
        let idle = provider
            .list_activity(request(idle_connection, None, 200))
            .await
            .unwrap();
        assert!(idle.items.is_empty());
        assert!(idle.next_cursor.is_none());
    }

    #[tokio::test]
    async fn endpoint_rejects_foreign_malformed_and_cross_account_requests() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let foreign = register_connection(&provider, account_key).await;
        let cursor = format!(
            "{CURSOR_PREFIX}:{connection}:1:{}:{}",
            RANK_OUTBOX,
            Uuid::new_v4()
        );
        let error = provider
            .list_activity(request(foreign, Some(cursor.clone()), 200))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::InvalidRequest);
        assert!(
            error.message.contains("different connection"),
            "{}",
            error.message
        );
        let error = provider
            .list_activity(request(
                connection,
                Some("activity-v1:broken".to_owned()),
                200,
            ))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::InvalidRequest);
        // Page bounds are enforced exactly.
        for limit in [0, 201] {
            let error = provider
                .list_activity(request(connection, None, limit))
                .await
                .unwrap_err();
            assert_eq!(error.code, wire::ProtocolErrorCode::InvalidRequest);
        }
        // A connection owned by another account is not visible here.
        let other_account = hfdrive_core::ids::AccountKey::from_subject(
            "https://huggingface.co",
            "activity-other-subject",
        );
        record_account(&provider, other_account, "activity-other-subject").await;
        let other = register_connection(&provider, other_account).await;
        let error = provider
            .list_activity(request(other, None, 200))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::NotFound);
    }

    #[tokio::test]
    async fn endpoint_pages_without_omission_or_duplication() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        let mut expected_names = Vec::new();
        for index in 0..5 {
            let name = format!("file-{index}.txt");
            let entry = crate::sync::outbox::intent_entry(
                connection,
                OperationId::new(),
                Some(root),
                None,
                None,
                1,
                &intent_create(ItemId::new(), root, &name),
            )
            .unwrap();
            account.record_outbox(entry).await.unwrap();
            expected_names.push(name);
        }

        // Walk every page with a small limit: every record exactly once.
        let mut seen = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let page = provider
                .list_activity(request(connection, cursor.clone(), 2))
                .await
                .unwrap();
            pages += 1;
            for record in &page.items {
                seen.push(record.item_name.clone());
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
            assert!(pages <= 8, "paging must terminate");
        }
        seen.sort();
        expected_names.sort();
        assert_eq!(seen, expected_names);
        assert!(pages >= 3, "limit 2 over 5 records needs several pages");

        // started_at is the persisted creation time of the row, not now.
        let rows = account
            .list_outbox_rows(connection, None, 200)
            .await
            .unwrap();
        let mut timestamps: Vec<String> = rows
            .iter()
            .map(|row| activity_timestamp(row.created_at_ms).unwrap())
            .collect();
        timestamps.sort();
        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        let mut projected: Vec<String> = page
            .items
            .iter()
            .map(|record| record.started_at.clone())
            .collect();
        projected.sort();
        assert_eq!(projected, timestamps);
    }

    #[tokio::test]
    async fn endpoint_fails_closed_on_missing_name_evidence() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        // A content intent whose item exists in neither the intent name, the
        // registry nor a base record: name evidence is missing.
        let missing_item = ItemId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            OperationId::new(),
            Some(missing_item),
            None,
            None,
            1,
            &SyncIntent::Content {
                item_id: *missing_item.as_uuid(),
                content: crate::sync::outbox::PendingContent {
                    upload_id: Uuid::new_v4(),
                    version_id: Uuid::new_v4(),
                    modified_at: "2026-01-01T00:00:00Z".to_owned(),
                },
            },
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let error = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::UnsupportedFormat);
        assert!(error.message.contains("name"), "{}", error.message);

        // The same change with its persisted base item record names itself.
        // (A fresh connection: the missing-evidence row above must keep
        // failing its own page closed rather than being silently skipped.)
        let connection = register_connection(&provider, account_key).await;
        let named_item = ItemId::new();
        // A valid base item record: only the empty root directory may be
        // parentless, so a named item carries its real parent id.
        let base = hfdrive_core::format::to_item_record_bytes(&hfdrive_core::format::ItemRecord {
            item_id: named_item,
            parent_id: Some(ItemId::new()),
            name: "based.txt".to_owned(),
            kind: hfdrive_core::format::ItemKind::File,
            item_revision: OperationId::new(),
            content_version_id: Some(VersionId::new()),
            deleted: false,
            content_operation: OperationId::new(),
            location_operation: OperationId::new(),
            deletion_operation: None,
        })
        .unwrap();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            OperationId::new(),
            Some(named_item),
            None,
            Some(String::from_utf8(base).unwrap()),
            1,
            &SyncIntent::Delete {
                item_id: *named_item.as_uuid(),
            },
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].item_name, "based.txt");
    }

    #[tokio::test]
    async fn endpoint_projects_persisted_work_error_as_failed() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, "stuck.txt"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        account
            .record_work_error(
                connection,
                WorkErrorKind::Outbox,
                *operation.as_uuid(),
                "permission_denied".to_owned(),
                "the bucket rejected the write".to_owned(),
            )
            .await
            .unwrap();

        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        let record = &page.items[0];
        assert_eq!(record.phase, wire::ActivityPhase::Failed);
        assert_eq!(record.direction, wire::ActivityDirection::Upload);
        let last_error = record
            .last_error
            .as_ref()
            .expect("failed work carries its error");
        assert_eq!(last_error.code, wire::ProtocolErrorCode::PermissionDenied);
        assert_eq!(last_error.message, "the bucket rejected the write");

        // A row parked on a user/auth action without failure evidence is an
        // explicit error, never a silent omission and never a guessed reason.
        account
            .clear_work_error(connection, WorkErrorKind::Outbox, *operation.as_uuid())
            .await
            .unwrap();
        let mut entry = account
            .outbox_entry(connection, operation)
            .await
            .unwrap()
            .expect("outbox row");
        entry.retry_class = RetryClass::NeedsAuth;
        entry.next_attempt_at_ms = Some(1);
        let evidence_row = OutboxWorkRow {
            entry: entry.clone(),
            created_at_ms: 1,
        };
        let mut evidence = Evidence::new(&account, connection);
        assert!(project_outbox(&mut evidence, &evidence_row).await.is_err());
    }

    #[tokio::test]
    async fn endpoint_stops_pages_at_the_frame_bound_and_covers_every_record() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        let mut names = Vec::new();
        for index in 0..3 {
            // Each name alone fits a frame; two of them do not.
            let name = format!("big-{index}-{}", "x".repeat(600_000));
            let entry = crate::sync::outbox::intent_entry(
                connection,
                OperationId::new(),
                Some(root),
                None,
                None,
                1,
                &intent_create(ItemId::new(), root, &name),
            )
            .unwrap();
            account.record_outbox(entry).await.unwrap();
            names.push(name);
        }
        // The page stops at the frame bound, not the request limit, and the
        // walk still covers every record exactly once.
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = provider
                .list_activity(request(connection, cursor.clone(), 200))
                .await
                .unwrap();
            assert_eq!(
                page.items.len(),
                1,
                "one oversized record per bounded frame"
            );
            seen.push(page.items[0].item_name.clone());
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        seen.sort();
        names.sort();
        assert_eq!(seen, names);
    }

    #[tokio::test]
    async fn endpoint_rejects_a_record_that_cannot_fit_a_frame() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        // A record that cannot fit even alone must be an explicit error, not
        // an endless empty-page cursor loop.
        let huge = format!("huge-{}", "y".repeat(2_000_000));
        let entry = crate::sync::outbox::intent_entry(
            connection,
            OperationId::new(),
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, &huge),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let error = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::FrameTooLarge);
    }

    #[tokio::test]
    async fn endpoint_live_spans_project_real_dispatch_progress() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        let engine = Arc::new(crate::sync::SyncEngine::new(
            crate::sync::EngineConfig {
                state_dir: provider.paths.base().to_path_buf(),
                user_sid: "test-user".to_owned(),
                device_id: DeviceId::new(),
                version: "test".to_owned(),
            },
            provider.state.clone(),
            Arc::new(provider.scheduler.clone()),
            provider.shutdown.child_token(),
        ));
        let mut provider = provider;
        provider.engine = Some(engine.clone());
        let completed = Arc::new(AtomicU64::new(128));
        let handle = engine
            .activity_registry()
            .begin(crate::sync::activity::LiveWork {
                connection_id: connection,
                activity_id: Uuid::new_v4(),
                kind: LiveWorkKind::Fetch,
                item_id: Some(root),
                path_hint: None,
                started_unix_ms: 1_000,
                total_bytes: Some(4_096),
                completed_bytes: completed.clone(),
            });

        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        let record = &page.items[0];
        assert_eq!(record.direction, wire::ActivityDirection::Download);
        assert_eq!(record.phase, wire::ActivityPhase::Downloading);
        assert_eq!(
            record.bytes_completed, 128,
            "only real delivered bytes are counted"
        );
        assert_eq!(record.bytes_total, Some(4_096));
        assert_eq!(
            record.started_at, "1970-01-01T00:00:01Z",
            "real dispatch time, not now"
        );
        assert_eq!(
            record.item_name, "",
            "the placeholder item resolves through the registry"
        );
        drop(handle);
        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert!(
            page.items.is_empty(),
            "finished spans are not in-flight activity"
        );
    }

    // ---- upload progress -----------------------------------------------

    const MIB: u64 = 1024 * 1024;

    #[tokio::test]
    async fn endpoint_projects_real_upload_progress_with_no_companion_row() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // A 129 MiB content upload mid-flight at 64 MiB observed: the staged
        // capture is ready and the actual upload path's payload journal
        // carries its real observed send/processing estimate. The journal row
        // is the operation's own payload round (its transfer id equals its
        // operation id) and must not surface as a second, zero-progress
        // companion row.
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, "big.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let snapshot = SnapshotId::new();
        account
            .begin_snapshot(
                connection,
                snapshot,
                Path::new("staging/big.bin").to_path_buf(),
            )
            .await
            .unwrap();
        account
            .complete_snapshot(connection, snapshot, 129 * MIB, Sha256Digest::of(b"big"))
            .await
            .unwrap();
        account
            .transition_outbox(
                connection,
                operation,
                OutboxTransition::SnapshotReady {
                    snapshot_id: snapshot,
                },
            )
            .await
            .unwrap();
        let journal = crate::sync::outbox::PayloadCheckpoints {
            capture: Some(crate::sync::outbox::CaptureEvidence {
                volume_serial_number: 7,
                file_id: [1; 16],
                size: 129 * MIB,
                last_write_time_100ns: 1,
                usn: None,
            }),
            completed_bytes: Some(64 * MIB),
            ..Default::default()
        };
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: crate::sync::outbox::transfer_id_for(operation),
                operation_id: Some(operation),
                direction: TransferDirection::Upload,
                version_id: None,
                range_start: None,
                range_end: None,
                state: TransferState::InProgress,
                sdk_resume_json: Some(serde_json::to_value(&journal).unwrap()),
                // The plan and the wire count are never completed progress.
                logical_bytes: 129 * MIB,
                wire_bytes: 384 * MIB,
            })
            .await
            .unwrap();

        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(
            page.items.len(),
            1,
            "no duplicate zero-progress companion record"
        );
        let record = &page.items[0];
        assert_eq!(record.direction, wire::ActivityDirection::Upload);
        assert_eq!(record.phase, wire::ActivityPhase::Uploading);
        assert_eq!(
            record.bytes_completed, 0,
            "no durable bytes before the CAS boundary"
        );
        assert_eq!(
            record.send_progress_bytes,
            Some(64 * MIB),
            "live send/processing estimate stays visible and separate"
        );
        assert_eq!(record.bytes_total, Some(129 * MIB));
        assert_eq!(record.item_name, "big.bin");
        // The estimate is its own canonical decimal-string member on the
        // wire, never folded into the durable counter.
        let rendered = serde_json::to_string(&page.items).unwrap();
        assert!(rendered.contains("\"send_progress_bytes\":\"67108864\""));
        assert!(rendered.contains("\"bytes_completed\":\"0\""));

        // Consolidation is projection-level: the payload journal row stays
        // durable work; only its duplicate projection is gone.
        let rows = account
            .list_transfer_rows(connection, None, 200)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn upload_progress_stays_correct_when_parked_bound_or_complete() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, "parked.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let snapshot = SnapshotId::new();
        account
            .begin_snapshot(
                connection,
                snapshot,
                Path::new("staging/parked.bin").to_path_buf(),
            )
            .await
            .unwrap();
        account
            .complete_snapshot(connection, snapshot, 129 * MIB, Sha256Digest::of(b"parked"))
            .await
            .unwrap();
        account
            .transition_outbox(
                connection,
                operation,
                OutboxTransition::SnapshotReady {
                    snapshot_id: snapshot,
                },
            )
            .await
            .unwrap();
        // Parked before the payload round: the journal carries only the plan,
        // and a plan is never completed progress.
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: crate::sync::outbox::transfer_id_for(operation),
                operation_id: Some(operation),
                direction: TransferDirection::Upload,
                version_id: None,
                range_start: None,
                range_end: None,
                state: TransferState::InProgress,
                sdk_resume_json: Some(
                    serde_json::to_value(&crate::sync::outbox::PayloadCheckpoints {
                        capture: Some(crate::sync::outbox::CaptureEvidence {
                            volume_serial_number: 7,
                            file_id: [2; 16],
                            size: 129 * MIB,
                            last_write_time_100ns: 1,
                            usn: None,
                        }),
                        ..Default::default()
                    })
                    .unwrap(),
                ),
                logical_bytes: 129 * MIB,
                wire_bytes: 0,
            })
            .await
            .unwrap();
        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.items[0].bytes_completed, 0,
            "a plan is not completed progress"
        );
        assert_eq!(
            page.items[0].send_progress_bytes, None,
            "a capture-only journal observed nothing: the member is omitted, never a zero"
        );
        assert_eq!(page.items[0].bytes_total, Some(129 * MIB));

        // Payload bound: the upload path proved the bytes reached their key,
        // so the record reports the whole payload as durable — never zero
        // beside a finished upload.
        let object = ObjectRef {
            key: PayloadKey::new(UploadId::new()),
            sha256: Sha256Digest::of(b"parked"),
            size: 129 * MIB,
            xet_file_id: XetFileId::new(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            )
            .unwrap(),
        };
        account
            .transition_outbox(
                connection,
                operation,
                OutboxTransition::PayloadReady { object_ref: object },
            )
            .await
            .unwrap();
        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].phase, wire::ActivityPhase::Uploading);
        assert_eq!(page.items[0].bytes_completed, 129 * MIB);
        assert_eq!(page.items[0].bytes_total, Some(129 * MIB));
        assert_eq!(
            page.items[0].send_progress_bytes, None,
            "a bound payload without an observed count reports no estimate"
        );

        // Quiet and complete: the finished operation leaves no activity and
        // its retired journal row never resurfaces as leftover work.
        account
            .update_transfer(
                connection,
                crate::sync::outbox::transfer_id_for(operation),
                TransferState::Succeeded,
                129 * MIB,
                0,
                None,
            )
            .await
            .unwrap();
        account
            .transition_outbox(
                connection,
                operation,
                OutboxTransition::MetadataReady {
                    candidate_commit: CommitId::new(),
                    candidate_head_json: serde_json::json!({}),
                    expected_etag: "etag".to_owned(),
                },
            )
            .await
            .unwrap();
        account
            .transition_outbox(connection, operation, OutboxTransition::Published)
            .await
            .unwrap();
        account
            .transition_outbox(connection, operation, OutboxTransition::LocalApplyPending)
            .await
            .unwrap();
        account
            .complete_outbox(connection, operation)
            .await
            .unwrap();
        let page = provider
            .list_activity(request(connection, None, 200))
            .await
            .unwrap();
        assert!(page.items.is_empty(), "quiet and complete stay empty");
        assert!(page.next_cursor.is_none());
    }

    // ---- CAS-blocked/rejected progress ----------------------------------

    #[tokio::test]
    async fn cas_blocked_or_rejected_progress_never_reports_durable_completion() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // A 129 MiB content upload whose ingestion boundary is crossed and
        // whose send/processing estimate has reached the whole payload while
        // the CAS upload is still blocked: processing is complete, durable
        // completion is not.
        let checkpoint = IngestionCheckpoint {
            target_key: "objects/cas".to_owned(),
            xet_file_id: XetFileId::new(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
            )
            .unwrap(),
            size: 129 * MIB,
            sha256: Sha256Digest::of(b"cas"),
            sdk_task_id: 1,
        };
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, "cas.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let snapshot = SnapshotId::new();
        account
            .begin_snapshot(
                connection,
                snapshot,
                Path::new("staging/cas.bin").to_path_buf(),
            )
            .await
            .unwrap();
        account
            .complete_snapshot(connection, snapshot, 129 * MIB, Sha256Digest::of(b"cas"))
            .await
            .unwrap();
        account
            .transition_outbox(
                connection,
                operation,
                OutboxTransition::SnapshotReady {
                    snapshot_id: snapshot,
                },
            )
            .await
            .unwrap();
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: crate::sync::outbox::transfer_id_for(operation),
                operation_id: Some(operation),
                direction: TransferDirection::Upload,
                version_id: None,
                range_start: None,
                range_end: None,
                state: TransferState::InProgress,
                sdk_resume_json: Some(
                    serde_json::to_value(&crate::sync::outbox::PayloadCheckpoints {
                        capture: Some(crate::sync::outbox::CaptureEvidence {
                            volume_serial_number: 7,
                            file_id: [3; 16],
                            size: 129 * MIB,
                            last_write_time_100ns: 1,
                            usn: None,
                        }),
                        ingested: Some(checkpoint.clone()),
                        cas_committed: None,
                        completed_bytes: Some(129 * MIB),
                    })
                    .unwrap(),
                ),
                logical_bytes: 129 * MIB,
                wire_bytes: 0,
            })
            .await
            .unwrap();

        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        let record = &page.items[0];
        assert_eq!(record.phase, wire::ActivityPhase::Uploading);
        assert_eq!(
            record.bytes_completed, 0,
            "an ingestion boundary is not durable completion"
        );
        assert_eq!(
            record.send_progress_bytes,
            Some(129 * MIB),
            "a whole-payload send estimate beside zero durable bytes is truthful"
        );
        assert_eq!(record.bytes_total, Some(129 * MIB));

        // A rejected CAS commit records its classified failure and still
        // completes zero durable bytes.
        account
            .record_work_error(
                connection,
                WorkErrorKind::Outbox,
                *operation.as_uuid(),
                "permission_denied".to_owned(),
                "the CAS rejected the upload".to_owned(),
            )
            .await
            .unwrap();
        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 1);
        let record = &page.items[0];
        assert_eq!(record.phase, wire::ActivityPhase::Failed);
        assert_eq!(
            record.bytes_completed, 0,
            "a rejected CAS commit completes 0 durable bytes"
        );
        assert_eq!(record.send_progress_bytes, Some(129 * MIB));
        assert_eq!(
            record
                .last_error
                .as_ref()
                .expect("failed work carries its error")
                .code,
            wire::ProtocolErrorCode::PermissionDenied
        );

        // A leftover payload journal whose operation record is gone projects
        // itself through its bound version: the crossed CAS checkpoint —
        // never the ingestion one — is what completes the payload durably.
        let version = VersionId::new();
        let item = ItemId::new();
        let mut item_row = registry_item(connection, item, Some(root), "cas-landed.bin");
        item_row.kind = hfdrive_state::ItemKind::File;
        item_row.content_version_id = Some(version);
        account.upsert_item(item_row).await.unwrap();
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: TransferId::new(),
                operation_id: Some(OperationId::new()),
                direction: TransferDirection::Upload,
                version_id: Some(version),
                range_start: None,
                range_end: None,
                state: TransferState::InProgress,
                sdk_resume_json: Some(
                    serde_json::to_value(&crate::sync::outbox::PayloadCheckpoints {
                        capture: Some(crate::sync::outbox::CaptureEvidence {
                            volume_serial_number: 7,
                            file_id: [4; 16],
                            size: 129 * MIB,
                            last_write_time_100ns: 1,
                            usn: None,
                        }),
                        ingested: Some(checkpoint.clone()),
                        cas_committed: Some(CasCommitCheckpoint {
                            target_key: checkpoint.target_key.clone(),
                            xet_file_id: checkpoint.xet_file_id.clone(),
                            size: 129 * MIB,
                            sha256: checkpoint.sha256,
                            sdk_task_id: checkpoint.sdk_task_id,
                        }),
                        completed_bytes: Some(64 * MIB),
                    })
                    .unwrap(),
                ),
                logical_bytes: 129 * MIB,
                wire_bytes: 0,
            })
            .await
            .unwrap();
        let page = provider
            .list_activity(request_with_send(connection, None, 200))
            .await
            .unwrap();
        let record = page
            .items
            .iter()
            .find(|record| record.item_name == "cas-landed.bin")
            .expect("the landed journal row projects itself");
        assert_eq!(record.direction, wire::ActivityDirection::Upload);
        assert_eq!(record.bytes_completed, 129 * MIB);
        assert_eq!(record.send_progress_bytes, Some(64 * MIB));
    }

    // ---- small pages cannot starve independent work ---------------------

    #[tokio::test]
    async fn consolidated_companion_journals_never_starve_a_later_independent_transfer() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // Two unfinished content uploads whose payload journals are
        // consolidated into their outbox records. Their identifiers are
        // crafted to sort before the independent download's in the transfer
        // source's keyset order however the insertion clock groups the rows,
        // so the download deterministically sits behind both companion
        // journals.
        for (ordinal, name) in [(1u128, "one.bin"), (2u128, "two.bin")] {
            let operation =
                OperationId::from_uuid(Uuid::from_u128(ordinal)).expect("nonzero identifier");
            let entry = crate::sync::outbox::intent_entry(
                connection,
                operation,
                Some(root),
                None,
                None,
                1,
                &intent_create(ItemId::new(), root, name),
            )
            .unwrap();
            account.record_outbox(entry).await.unwrap();
            account
                .record_transfer(TransferRecord {
                    connection_id: connection,
                    transfer_id: crate::sync::outbox::transfer_id_for(operation),
                    operation_id: Some(operation),
                    direction: TransferDirection::Upload,
                    version_id: None,
                    range_start: None,
                    range_end: None,
                    state: TransferState::InProgress,
                    sdk_resume_json: None,
                    logical_bytes: 129 * MIB,
                    wire_bytes: 0,
                })
                .await
                .unwrap();
        }

        // An independent download range behind both journals.
        let version = VersionId::new();
        let item = ItemId::new();
        let mut item_row = registry_item(connection, item, Some(root), "later.bin");
        item_row.kind = hfdrive_state::ItemKind::File;
        item_row.content_version_id = Some(version);
        account.upsert_item(item_row).await.unwrap();
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: TransferId::from_uuid(Uuid::from_u128(3)).expect("nonzero identifier"),
                operation_id: None,
                direction: TransferDirection::Download,
                version_id: Some(version),
                range_start: Some(0),
                range_end: Some(4_096),
                state: TransferState::InProgress,
                sdk_resume_json: None,
                logical_bytes: 0,
                wire_bytes: 0,
            })
            .await
            .unwrap();

        // One-record pages walk every source to its end; the independent
        // download must survive the consolidated companions that sort
        // before it, appear exactly once, and never be duplicated.
        let mut names = Vec::new();
        let mut cursor = None;
        for _ in 0..8 {
            let page = provider
                .list_activity(request(connection, cursor.clone(), 1))
                .await
                .unwrap();
            for record in &page.items {
                names.push(record.item_name.clone());
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            vec![
                "later.bin".to_owned(),
                "one.bin".to_owned(),
                "two.bin".to_owned()
            ],
            "consolidated journals never hide later independent work, got {names:?}"
        );
    }

    // ---- real in-flight ingestion progress -------------------------------

    /// Sentinel on the observed-count channel: the ingestion call is
    /// blocked mid-upload and has not returned.
    const INGEST_BLOCKED: u64 = u64::MAX;

    /// A payload-ingestion boundary that reports real observed byte counts
    /// in two steps and then blocks until the test releases it, so the
    /// projection is observed mid-ingestion rather than after the call
    /// returns.
    struct BlockingIngestRemote {
        /// Observed counts (or [`INGEST_BLOCKED`] once fully blocked).
        acked: tokio::sync::mpsc::UnboundedSender<u64>,
        /// The test's per-step continuation.
        resume: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<()>>,
    }

    impl RemoteOps for BlockingIngestRemote {
        type Reader = UnusedReader;
        type Events = UnusedEvents;
        type OrdinaryReader = UnusedOrdinaryRead;

        fn event_source(&self) -> Result<Self::Events, RemoteError> {
            panic!("unexpected event source in an ingestion-progress scenario")
        }

        async fn read_head(
            &self,
            _: &CancellationToken,
        ) -> Result<Option<RemoteHead>, RemoteError> {
            panic!("unexpected HEAD read in an ingestion-progress scenario")
        }

        async fn initialize(
            &self,
            _: PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<InitOutcome, RemoteError> {
            panic!("unexpected initialization in an ingestion-progress scenario")
        }

        async fn publish(
            &self,
            _: &RemoteHead,
            _: PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<PublishResult, RemoteError> {
            panic!("unexpected publication in an ingestion-progress scenario")
        }

        async fn resolve_uncertain(
            &self,
            _: &PublicationCandidate,
            _: Option<AncestryCursor>,
            _: &CancellationToken,
        ) -> Result<UncertainResolution, RemoteError> {
            panic!("unexpected ancestry resolution in an ingestion-progress scenario")
        }

        async fn find_committed_operation(
            &self,
            _: CommitId,
            _: OperationId,
            _: &CancellationToken,
        ) -> Result<Option<CommitId>, RemoteError> {
            panic!("unexpected operation search in an ingestion-progress scenario")
        }

        async fn read_metadata(
            &self,
            _: MetadataRecord,
            _: &CancellationToken,
        ) -> Result<Bytes, RemoteError> {
            panic!("unexpected metadata read in an ingestion-progress scenario")
        }

        async fn ingest_payload(
            &self,
            _: &StableSnapshot,
            _: &CancellationToken,
        ) -> Result<IngestionCheckpoint, RemoteError> {
            panic!("this scenario drives the progress-carrying ingestion")
        }

        async fn ingest_payload_progress(
            &self,
            snapshot: &StableSnapshot,
            progress: &UploadProgress,
            _: &CancellationToken,
        ) -> Result<IngestionCheckpoint, RemoteError> {
            // Real observed send/processing counts at 32 MiB and 64 MiB of
            // the payload, each held until the test has observed the
            // projection; then this call stays blocked until the test
            // releases it.
            progress.acknowledge(32 * MIB);
            self.acked.send(32 * MIB).unwrap();
            let _ = self.resume.lock().await.recv().await;
            progress.acknowledge(64 * MIB);
            self.acked.send(64 * MIB).unwrap();
            let _ = self.resume.lock().await.recv().await;
            self.acked.send(INGEST_BLOCKED).unwrap();
            let _ = self.resume.lock().await.recv().await;
            Ok(IngestionCheckpoint {
                target_key: format!("objects/{}", snapshot.upload_id),
                xet_file_id: XetFileId::new(snapshot.sha256.to_string())
                    .map_err(|_| RemoteError::InvalidResponse)?,
                size: snapshot.size,
                sha256: snapshot.sha256,
                sdk_task_id: 1,
            })
        }

        async fn commit_payload_cas(
            &self,
            _: &StableSnapshot,
            ingested: &IngestionCheckpoint,
            _: &CancellationToken,
        ) -> Result<CasCommitCheckpoint, RemoteError> {
            Ok(CasCommitCheckpoint {
                target_key: ingested.target_key.clone(),
                xet_file_id: ingested.xet_file_id.clone(),
                size: ingested.size,
                sha256: ingested.sha256,
                sdk_task_id: ingested.sdk_task_id,
            })
        }

        async fn bind_payload(
            &self,
            snapshot: &StableSnapshot,
            _: &CasCommitCheckpoint,
            _: &CancellationToken,
        ) -> Result<ObjectRef, RemoteError> {
            Ok(ObjectRef {
                key: PayloadKey::new(snapshot.upload_id),
                sha256: snapshot.sha256,
                size: snapshot.size,
                xet_file_id: XetFileId::new(snapshot.sha256.to_string())
                    .map_err(|_| RemoteError::InvalidResponse)?,
            })
        }

        async fn open_range(
            &self,
            _: &ObjectRef,
            _: ByteRange,
            _: &RangeCache,
            _: &CancellationToken,
        ) -> Result<Self::Reader, RemoteError> {
            panic!("unexpected range open in an ingestion-progress scenario")
        }

        async fn probe_read(&self, _: &CancellationToken) -> Result<(), RemoteError> {
            panic!("unexpected read probe in an ingestion-progress scenario")
        }

        async fn probe_write(&self, _: &CancellationToken) -> Result<(), RemoteError> {
            panic!("unexpected write probe in an ingestion-progress scenario")
        }

        async fn list_ordinary(
            &self,
            _: Option<OrdinaryCursor>,
            _: &CancellationToken,
        ) -> Result<OrdinaryListing, RemoteError> {
            panic!("unexpected ordinary listing in an ingestion-progress scenario")
        }

        async fn observe_ordinary(
            &self,
            _: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Option<OrdinaryObject>, RemoteError> {
            panic!("unexpected ordinary observation in an ingestion-progress scenario")
        }

        async fn open_ordinary(
            &self,
            _: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Self::OrdinaryReader, RemoteError> {
            panic!("unexpected ordinary read in an ingestion-progress scenario")
        }

        async fn write_ordinary(
            &self,
            _: &OrdinaryPath,
            _: OrdinaryGuard,
            _: &StableSnapshot,
            _: &CancellationToken,
        ) -> Result<OrdinaryWriteOutcome, RemoteError> {
            panic!("unexpected ordinary write in an ingestion-progress scenario")
        }

        async fn read_sync_record(
            &self,
            _: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Option<SyncRecord>, RemoteError> {
            panic!("unexpected sync-record read in an ingestion-progress scenario")
        }

        async fn write_sync_record(
            &self,
            _: &OrdinaryPath,
            _: OrdinaryGuard,
            _: Bytes,
            _: &CancellationToken,
        ) -> Result<OrdinaryWriteOutcome, RemoteError> {
            panic!("unexpected sync-record write in an ingestion-progress scenario")
        }
    }

    /// One bounded handshake wait: a broken upload that never reaches the
    /// acknowledgement boundary fails the test instead of hanging it.
    async fn recv_ack(rx: &mut tokio::sync::mpsc::UnboundedReceiver<u64>) -> u64 {
        tokio::time::timeout(std::time::Duration::from_secs(30), rx.recv())
            .await
            .expect("the upload handshake must advance")
            .expect("the upload path keeps its acknowledgement channel open")
    }

    /// Runs one upload beside its acknowledgement handshake. The upload's
    /// own result — including a failure before any ingestion — propagates the
    /// moment it lands, so a handshake waiting for acknowledgements that will
    /// never come can never pin the join open.
    async fn run_upload_with_handshake<T>(
        upload: impl Future<Output = Result<(), PublishError>>,
        handshake: impl Future<Output = T>,
    ) -> Result<(), PublishError> {
        tokio::pin!(upload);
        tokio::pin!(handshake);
        let upload_result = tokio::select! {
            biased;
            result = &mut upload => Some(result),
            _ = &mut handshake => None,
        };
        match upload_result {
            Some(result) => result,
            // The handshake ran to its end; the upload's own result still
            // decides the join.
            None => upload.await,
        }
    }

    /// Polls the real projection until `name`'s record shows `expected` as
    /// its live send/processing estimate, then returns the record — bounded,
    /// so a broken advance fails instead of hanging.
    async fn wait_for_projected_send(
        provider: &Provider,
        connection: ConnectionId,
        name: &str,
        expected: u64,
    ) -> wire::ActivityRecord {
        for _ in 0..2_000 {
            let page = provider
                .list_activity(request_with_send(connection, None, 200))
                .await
                .unwrap();
            if let Some(record) = page.items.iter().find(|record| record.item_name == name)
                && record.send_progress_bytes == Some(expected)
            {
                return record.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("projected send estimate for {name} never reached {expected}");
    }

    #[tokio::test]
    async fn upload_progress_advances_while_ingestion_is_still_blocked() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // A real 129 MiB local source file for the content upload; the capture
        // stage runs for real against it.
        let directory = tempfile::tempdir().unwrap();
        let root_dir = directory.path().join("drive");
        std::fs::create_dir(&root_dir).unwrap();
        let staging = directory.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let source = ItemId::new();
        let mut source_row = registry_item(connection, source, Some(root), "blocked.bin");
        source_row.kind = hfdrive_state::ItemKind::File;
        account.upsert_item(source_row).await.unwrap();
        std::fs::File::create(root_dir.join("blocked.bin"))
            .unwrap()
            .set_len(129 * MIB)
            .unwrap();

        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(source),
            None,
            None,
            1,
            &intent_create(source, root, "blocked.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let entry = account
            .outbox_entry(connection, operation)
            .await
            .unwrap()
            .unwrap();

        let (acked_tx, mut acked_rx) = tokio::sync::mpsc::unbounded_channel();
        let (resume_tx, resume_rx) = tokio::sync::mpsc::unbounded_channel();
        let remote = BlockingIngestRemote {
            acked: acked_tx,
            resume: tokio::sync::Mutex::new(resume_rx),
        };
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let plan_cache = crate::sync::plan::PlanCache::default();
        let ctx = crate::sync::publish::RoundContext {
            state: &account,
            remote: &remote,
            connection,
            workspace: WorkspaceId::new(),
            root_item_id: root,
            device_id: DeviceId::new(),
            mode: hfdrive_core::reconcile::ReconcileMode::Writable,
            root: &root_dir,
            staging_dir: &staging,
            recovery_dir: &staging,
            scheduler: &provider.scheduler,
            echo: &echo,
            plan_cache: &plan_cache,
            cancel: &cancel,
        };

        let drive = async {
            // 32 MiB observed mid-ingestion reaches the projection while the
            // ingestion call is still blocked — as send progress, with no
            // durable bytes yet.
            assert_eq!(recv_ack(&mut acked_rx).await, 32 * MIB);
            let record =
                wait_for_projected_send(&provider, connection, "blocked.bin", 32 * MIB).await;
            assert_eq!(record.bytes_completed, 0, "no durable bytes mid-ingestion");
            resume_tx.send(()).unwrap();
            // 64 MiB of the 129 MiB payload, still mid-flight.
            assert_eq!(recv_ack(&mut acked_rx).await, 64 * MIB);
            let record =
                wait_for_projected_send(&provider, connection, "blocked.bin", 64 * MIB).await;
            assert_eq!(record.bytes_completed, 0);
            resume_tx.send(()).unwrap();
            // The ingestion call now reports itself blocked: the wire record
            // already carries the real mid-flight send estimate and no
            // durable bytes.
            assert_eq!(recv_ack(&mut acked_rx).await, INGEST_BLOCKED);
            let page = provider
                .list_activity(request_with_send(connection, None, 200))
                .await
                .unwrap();
            assert_eq!(
                page.items.len(),
                1,
                "no duplicate zero-progress companion record"
            );
            let record = &page.items[0];
            assert_eq!(record.direction, wire::ActivityDirection::Upload);
            assert_eq!(record.phase, wire::ActivityPhase::Uploading);
            assert_eq!(record.bytes_completed, 0);
            assert_eq!(record.send_progress_bytes, Some(64 * MIB));
            assert_eq!(record.bytes_total, Some(129 * MIB));
            resume_tx.send(()).unwrap();
        };
        // The upload's own result propagates the moment it lands and every
        // handshake wait is bounded: this join can neither hang on an
        // acknowledgement that never comes nor hide a failing upload.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(120),
            run_upload_with_handshake(crate::sync::publish::upload_entry(&ctx, &entry), drive),
        )
        .await
        .expect("the bounded upload handshake must finish");
        result.unwrap();

        // The released ingestion crossed its boundary and the CAS commit
        // completed: the journal's durable bytes are the CAS checkpoint's
        // verified size, and the send estimate stays the transport's own
        // observed count — the ingestion size is never stamped onto it.
        assert_eq!(
            account
                .outbox_entry(connection, operation)
                .await
                .unwrap()
                .unwrap()
                .state,
            OutboxState::PayloadReady
        );
        let journal = crate::sync::publish::load_journal(&account, connection, operation)
            .await
            .unwrap();
        assert_eq!(journal.durable_completed_bytes(), 129 * MIB);
        assert_eq!(
            journal.send_progress_bytes(),
            Some(64 * MIB),
            "the estimate stays the transport's own observed count — the ingestion size is never stamped onto it"
        );
    }

    // ---- early upload failure -------------------------------------------

    #[tokio::test]
    async fn an_upload_that_fails_before_ingestion_propagates_without_hanging_the_handshake() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // The content entry's source item is deliberately absent from the
        // registry: the upload fails in its capture stage, before any
        // ingestion and before any acknowledgement can exist.
        let source = ItemId::new();
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(source),
            None,
            None,
            1,
            &intent_create(source, root, "blocked.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        let entry = account
            .outbox_entry(connection, operation)
            .await
            .unwrap()
            .unwrap();

        let (acked_tx, mut acked_rx) = tokio::sync::mpsc::unbounded_channel();
        let (_resume_tx, resume_rx) = tokio::sync::mpsc::unbounded_channel();
        let remote = BlockingIngestRemote {
            acked: acked_tx,
            resume: tokio::sync::Mutex::new(resume_rx),
        };
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let plan_cache = crate::sync::plan::PlanCache::default();
        let directory = tempfile::tempdir().unwrap();
        let root_dir = directory.path().join("drive");
        std::fs::create_dir(&root_dir).unwrap();
        let staging = directory.path().join("staging");
        std::fs::create_dir(&staging).unwrap();
        let ctx = crate::sync::publish::RoundContext {
            state: &account,
            remote: &remote,
            connection,
            workspace: WorkspaceId::new(),
            root_item_id: root,
            device_id: DeviceId::new(),
            mode: hfdrive_core::reconcile::ReconcileMode::Writable,
            root: &root_dir,
            staging_dir: &staging,
            recovery_dir: &staging,
            scheduler: &provider.scheduler,
            echo: &echo,
            plan_cache: &plan_cache,
            cancel: &cancel,
        };

        let handshake = async {
            // No acknowledgement can ever arrive: the upload's failure must
            // release this wait, never the other way round.
            let _ = recv_ack(&mut acked_rx).await;
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            run_upload_with_handshake(crate::sync::publish::upload_entry(&ctx, &entry), handshake),
        )
        .await
        .expect("an early upload failure must propagate instead of hanging the join");
        assert!(
            matches!(result, Err(PublishError::Capture { .. })),
            "the capture-stage failure is the upload's result: {result:?}"
        );
        assert!(
            matches!(
                acked_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the failed upload never reached the ingestion boundary"
        );
    }

    // ---- IPC 1.0 compatibility -----------------------------------------

    /// The pre-estimate wire shape of an activity record: exactly the IPC 1.0
    /// members under the same strict decoder rules old clients use. It
    /// decodes this provider's un-opted responses and every `activity_changed`
    /// payload and rejects any member it does not know, so a successful parse
    /// proves the payload is old-decoder safe.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldActivityRecord {
        #[allow(dead_code)]
        activity_id: Uuid,
        #[allow(dead_code)]
        connection_id: Uuid,
        #[allow(dead_code)]
        item_id: Option<Uuid>,
        #[allow(dead_code)]
        item_name: String,
        #[allow(dead_code)]
        direction: String,
        #[allow(dead_code)]
        phase: String,
        #[allow(dead_code)]
        bytes_completed: String,
        #[allow(dead_code)]
        bytes_total: Option<String>,
        #[allow(dead_code)]
        started_at: String,
        #[allow(dead_code)]
        last_error: Option<serde_json::Value>,
    }

    /// The pre-estimate `activity_changed` event payload, same strictness.
    #[derive(Debug, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct OldActivityChangedEvent {
        #[allow(dead_code)]
        sequence: String,
        #[allow(dead_code)]
        changes: Vec<OldActivityRecord>,
    }

    #[tokio::test]
    async fn old_decoders_and_old_clients_stay_compatible() {
        let (provider, connection, account_key) = signed_in_provider().await;
        let account = provider.state.open_account(account_key).await.unwrap();
        let root = ItemId::new();
        account
            .upsert_item(registry_item(connection, root, None, ""))
            .await
            .unwrap();

        // One mid-flight content upload with real journaled send progress,
        // so the un-opted/opted difference is observable.
        let operation = OperationId::new();
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(root),
            None,
            None,
            1,
            &intent_create(ItemId::new(), root, "compat.bin"),
        )
        .unwrap();
        account.record_outbox(entry).await.unwrap();
        account
            .record_transfer(TransferRecord {
                connection_id: connection,
                transfer_id: crate::sync::outbox::transfer_id_for(operation),
                operation_id: Some(operation),
                direction: TransferDirection::Upload,
                version_id: None,
                range_start: None,
                range_end: None,
                state: TransferState::InProgress,
                sdk_resume_json: Some(
                    serde_json::to_value(&crate::sync::outbox::PayloadCheckpoints {
                        capture: Some(crate::sync::outbox::CaptureEvidence {
                            volume_serial_number: 7,
                            file_id: [5; 16],
                            size: 129 * MIB,
                            last_write_time_100ns: 1,
                            usn: None,
                        }),
                        completed_bytes: Some(64 * MIB),
                        ..Default::default()
                    })
                    .unwrap(),
                ),
                logical_bytes: 129 * MIB,
                wire_bytes: 0,
            })
            .await
            .unwrap();

        // An old client's request (no opt-in member at all) parses and never
        // opts in; the response then carries no `send_progress_bytes`, which
        // the strict old decoder accepts member-for-member.
        let old_request: wire::ListActivityRequest = serde_json::from_value(serde_json::json!({
            "connection_id": connection.to_string(),
            "limit": 50,
        }))
        .unwrap();
        assert!(old_request.include_send_progress.is_none());
        let page = provider.list_activity(old_request).await.unwrap();
        let rendered = serde_json::to_string(&page.items).unwrap();
        assert!(
            !rendered.contains("send_progress_bytes"),
            "an un-opted page is exactly the IPC 1.0 record shape"
        );
        for item in &page.items {
            serde_json::from_value::<OldActivityRecord>(serde_json::to_value(item).unwrap())
                .expect("old strict decoders keep reading un-opted pages");
        }

        // The unsolicited event payload carries the legacy record shape at
        // the wire boundary: even an opted-in record (with a live estimate)
        // converts in without it.
        let event = wire::ActivityChangedEvent {
            sequence: 1,
            changes: page
                .items
                .iter()
                .map(wire::ActivityEventRecord::from)
                .collect(),
        };
        let mut estimated = page.items[0].clone();
        estimated.send_progress_bytes = Some(64 * MIB);
        let event = wire::ActivityChangedEvent {
            changes: std::iter::once(wire::ActivityEventRecord::from(&estimated))
                .chain(event.changes)
                .collect(),
            ..event
        };
        let rendered = serde_json::to_string(&event).unwrap();
        assert!(
            !rendered.contains("send_progress_bytes"),
            "the event boundary drops the estimate even from an opted-in record"
        );
        serde_json::from_value::<OldActivityChangedEvent>(serde_json::to_value(&event).unwrap())
            .expect("old strict decoders keep reading activity_changed events");

        // The opted-in request is a plain additive member and round-trips;
        // only its response carries the estimate alongside the durable
        // counter.
        let opted = request_with_send(connection, None, 50);
        let round_trip: wire::ListActivityRequest =
            serde_json::from_value(serde_json::to_value(&opted).unwrap()).unwrap();
        assert_eq!(round_trip, opted);
        assert_eq!(opted.include_send_progress, Some(true));
        let page = provider.list_activity(opted).await.unwrap();
        let record = &page.items[0];
        assert_eq!(record.send_progress_bytes, Some(64 * MIB));
        assert_eq!(record.bytes_completed, 0);
        serde_json::from_value::<wire::ActivityRecord>(serde_json::to_value(record).unwrap())
            .expect("new strict decoders read opted pages");
    }
}
