//! The ordinary bucket tree inside one drive round: complete inventory and
//! direct observations overlaid on the committed catalog before planning, and
//! guarded publication of final live content at the ordinary keys before the
//! `HEAD` commit.
//!
//! The ordinary Hub tree is a peer of the committed catalog:
//!
//! * Hub-side ordinary objects are adopted into the catalog (streamed to
//!   durable staging, hash-verified against a second direct observation and
//!   retained under `.hfdrive/objects/<upload-id>` through the existing
//!   native checkpoints) — never moved, never re-PUT;
//! * local final content is published at its ordinary key with
//!   `If-None-Match: *` / `If-Match` on the destination validator (or
//!   expected absence) captured while planning — never a freshly observed
//!   ETag that could authorize overwriting an intervening Hub edit. There is
//!   no unguarded user write and no delete surface;
//! * a remote deletion or rename cleanup the service cannot guard becomes an
//!   exact manual action, and the path never reports up to date until a
//!   direct observation confirms the user removed it.
//!
//! Every pending transition (with its durable operation identity) is recorded
//! before its effects; every settlement happens against the committed catalog
//! plus a direct observation of the exact key — never a listing gap.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use hfdrive_core::format::{
    ChangeKind, DisplayMetadata, ItemKind, ItemRecord, is_canonical_timestamp,
};
use hfdrive_core::ids::{ItemId, OperationId, SnapshotId, UploadId, VersionId};
use hfdrive_core::path_agreement::{
    AgreedContent, AgreedDeletion, AgreedState, CandidateEvidence, DesiredState,
    DestinationEvidence, PendingTransition, TransitionEvidence, TransitionKind,
};
use hfdrive_core::reconcile::{CatalogView, ItemState, PlannedVersion, ReconcilePlan, RemoteOp};
use hfdrive_core::storage::{ObjectRef, OrdinaryPath, Sha256Digest, StableSnapshot};
use hfdrive_state::TransferState;
use sha2::Digest;
use tokio_util::sync::CancellationToken;

use crate::scheduler::{Scheduler, WorkClass};
use crate::sync::ordinary::{coalesce_plan, ordinary_file_record, ordinary_item_id};
use crate::sync::ordinary_agreement::{
    self, AgreementWork, AncestorMoveEvidence, OrdinaryError, StagingEvidence,
};
use crate::sync::ordinary_remote::{
    OrdinaryConflict, OrdinaryConflictKind, OrdinaryCursor, OrdinaryEntry, OrdinaryGuard,
    OrdinaryObject, OrdinaryTree, OrdinaryWriteOutcome, classify_inventory,
};
use crate::sync::remote::{RangeSource, RemoteError, RemoteOps};

/// Everything one ordinary pass needs about the connection.
pub(crate) struct OrdinaryContext<'a, R: RemoteOps> {
    pub state: &'a hfdrive_state::AccountStore,
    pub remote: &'a R,
    pub connection: hfdrive_core::ids::ConnectionId,
    pub workspace: hfdrive_core::ids::WorkspaceId,
    pub root_item: ItemId,
    pub binding: hfdrive_core::path_agreement::AgreementBinding,
    /// Local sync root; conflict-copy names are checked against its
    /// filesystem so an uncaptured user file is never overwritten.
    pub root: &'a Path,
    pub staging_dir: &'a Path,
    pub scheduler: &'a Scheduler,
    pub writable: bool,
    /// Exact ordinary paths whose local bytes are still being captured. Their
    /// remote object is left untouched this pass so it cannot replace the
    /// local file before the capture is durable.
    pub deferred_paths: BTreeSet<OrdinaryPath>,
    /// Local items with active work, by their intended exact path. Ordinary
    /// imports use these to detect an uncommitted local occupant and preserve
    /// the Hub object at a conflict path instead of merging it into that
    /// local item.
    pub local_paths: BTreeMap<OrdinaryPath, ItemId>,
    /// Verified local payload identity for items whose bytes are already
    /// captured/uploaded: exact size and Xet content id. A Hub object with the
    /// same identity is adoptable in place, never a conflict copy.
    pub local_content: BTreeMap<ItemId, (u64, String)>,
    pub cancel: &'a CancellationToken,
}

/// What one ordinary pass observed and absorbed. `ops`/`versions` overlay the
/// committed catalog before planning; `adopted` maps each exact path to the
/// verified size and SHA-256 its ordinary object already holds — those bytes
/// are the source of their content and the key is only ever re-written when
/// the plan's final content for the path differs from them.
#[derive(Debug, Default)]
pub(crate) struct OrdinaryOverlay {
    pub ops: Vec<RemoteOp>,
    pub versions: Vec<PlannedVersion>,
    pub conflicts: Vec<OrdinaryConflict>,
    pub adopted: BTreeMap<OrdinaryPath, (u64, Sha256Digest)>,
    /// The destination guard captured while planning, per exact path: the
    /// strong validator the key held when this pass observed it, or `None`
    /// for a directly observed expected absence. Ordinary writes use exactly
    /// this capture (or the preserved guard evidence of an existing
    /// agreement transition) — never a newly observed ETag.
    pub guards: BTreeMap<OrdinaryPath, Option<DestinationEvidence>>,
    pub complete_inventory: bool,
    /// Ordinary changes this pass could not absorb (read-only connections,
    /// suppressed cleanup targets, objects changed under an import). They
    /// stay pending and are never claimed current.
    pub drift: usize,
    /// The exact manual Hub actions still outstanding on this device's local
    /// path-agreement rows (each counted row's recorded pending transition
    /// carries its exact manual action). This is durable row state, not this
    /// pass's accounting: it persists across rounds and read-only passes, and
    /// falls only when an observed removal settles the row's transition.
    pub manual: usize,
    /// Paths whose latest agreement item/version disagrees with the catalog
    /// this round planned against: their writes wait for a refreshed round
    /// and are never authorized by a guard captured against stale evidence.
    pub replan: BTreeSet<OrdinaryPath>,
    /// Exact keys quarantined by collection, including every colliding
    /// directory component. Publication also checks a path's ancestors so a
    /// new local descendant absent from both inventories stays quarantined.
    pub quarantined: BTreeSet<OrdinaryPath>,
    /// Items whose local content is still being captured. Their ordinary
    /// import is deferred for this round so the remote version cannot replace
    /// the local file before its bytes are durable.
    pub deferred: BTreeSet<ItemId>,
}

// ---------------------------------------------------------------------------
// The working namespace index
// ---------------------------------------------------------------------------

/// The working path/identity index over one catalog namespace: live occupants
/// by exact path, historical (tombstoned) occupants by exact path and identity,
/// and every item's exact path. A lookup prefers the live occupant of a path — a
/// tombstone never shadows the live item sharing its path, whatever order the
/// catalog iterates them in — while identity probes see every item, live or
/// historical, so no two paths ever claim one identity.
#[derive(Debug, Default, Clone)]
pub(crate) struct Occupancy {
    live: BTreeMap<OrdinaryPath, ItemState>,
    historical: BTreeMap<OrdinaryPath, ItemState>,
    by_id: BTreeMap<ItemId, OrdinaryPath>,
    deleted_by_id: BTreeMap<ItemId, ItemState>,
}

impl Occupancy {
    /// Builds the index of one catalog view, resolving every item's exact
    /// path from its ancestry. Existing path identities and tombstones keep
    /// their exact paths; nothing is rewritten here.
    pub(crate) fn from_view(view: &CatalogView, root_item: ItemId) -> Result<Self, OrdinaryError> {
        let missing =
            |item: ItemId| OrdinaryError::Plan(format!("catalog item {item} has missing ancestry"));
        let mut occupancy = Occupancy::default();
        for item in view.iter().filter(|item| item.item_id != root_item) {
            let mut components = Vec::new();
            let mut current = item;
            let mut reached_root = false;
            for _ in 0..512 {
                components.push(current.name.as_str());
                let Some(parent) = current.parent_id else {
                    return Err(missing(item.item_id));
                };
                if parent == root_item {
                    reached_root = true;
                    break;
                }
                current = view.get(parent).ok_or_else(|| missing(item.item_id))?;
            }
            if !reached_root {
                return Err(OrdinaryError::Plan(format!(
                    "catalog item {} exceeds the namespace depth bound",
                    item.item_id
                )));
            }
            components.reverse();
            let path = OrdinaryPath::new(components.join("/"))
                .map_err(|error| OrdinaryError::Plan(error.to_string()))?;
            occupancy.insert(path, item.clone());
        }
        Ok(occupancy)
    }

    /// The occupant of one exact path: the live item when one shares the path
    /// with a tombstone, the tombstone otherwise.
    pub(crate) fn get(&self, path: &OrdinaryPath) -> Option<&ItemState> {
        self.live.get(path).or_else(|| self.historical.get(path))
    }

    /// The live occupant of one exact path, ignoring tombstones.
    pub(crate) fn live_at(&self, path: &OrdinaryPath) -> Option<&ItemState> {
        self.live.get(path)
    }

    /// The preferred occupant of every path (live over historical).
    fn iter(&self) -> impl Iterator<Item = (&OrdinaryPath, &ItemState)> {
        self.live.iter().chain(
            self.historical
                .iter()
                .filter(|(path, _)| !self.live.contains_key(path)),
        )
    }

    fn keys(&self) -> impl Iterator<Item = &OrdinaryPath> {
        self.iter().map(|(path, _)| path)
    }

    fn values(&self) -> impl Iterator<Item = &ItemState> {
        self.iter().map(|(_, state)| state)
    }

    /// Records one occupant. A live item takes the path over the tombstone
    /// sharing it; every identity — including a shadowed tombstone's — stays
    /// visible to [`Self::carried_elsewhere`].
    fn insert(&mut self, path: OrdinaryPath, state: ItemState) {
        self.by_id.insert(state.item_id, path.clone());
        if state.deleted {
            self.deleted_by_id.insert(state.item_id, state.clone());
            if self
                .live
                .get(&path)
                .is_some_and(|live| live.item_id == state.item_id)
            {
                self.live.remove(&path);
            }
            self.historical.insert(path, state);
        } else {
            self.deleted_by_id.remove(&state.item_id);
            self.live.insert(path, state);
        }
    }

    /// True when `item_id` is already carried at a different exact path (live
    /// or tombstoned, visible or shadowed): the derived identity of a
    /// recreated name must never claim an identity that lives elsewhere.
    fn carried_elsewhere(&self, at: &OrdinaryPath, item_id: ItemId) -> bool {
        self.by_id.get(&item_id).is_some_and(|path| path != at)
    }

    /// The live committed location of one identity: where the namespace
    /// currently carries it, when it carries it live. A replay checks the
    /// staged identity against this before re-emission, so a peer's committed
    /// move is never undone by a re-emission.
    fn live_location(&self, item_id: ItemId) -> Option<(&OrdinaryPath, &ItemState)> {
        let path = self.by_id.get(&item_id)?;
        let state = self.live.get(path)?;
        (state.item_id == item_id && !state.deleted).then_some((path, state))
    }

    /// The exact tombstone of one identity at one path, even when a later
    /// tombstone of another identity shadows it in the path-oriented index.
    fn deleted_at(&self, at: &OrdinaryPath, item_id: ItemId) -> Option<&ItemState> {
        if self.by_id.get(&item_id)? != at {
            return None;
        }
        self.deleted_by_id.get(&item_id)
    }

    /// The merged namespace as a plain map (live over historical): the shape
    /// the record builder reads.
    fn merged(&self) -> BTreeMap<OrdinaryPath, ItemState> {
        self.iter()
            .map(|(path, state)| (path.clone(), state.clone()))
            .collect()
    }
}

/// What one ordinary publication pass did before the `HEAD` write.
#[derive(Debug, Default)]
pub(crate) struct OrdinaryPublication {
    pub written: usize,
    pub unchanged: usize,
    pub manual: usize,
    pub conflicts: Vec<OrdinaryConflict>,
    pub drift: usize,
    /// Guarded writes that did not land under their guard. Any nonzero count
    /// blocks the `HEAD` commit: the catalog never claims bytes that are not
    /// at their ordinary key.
    pub unlanded: usize,
    /// Cleanup obligations that could not be installed or matched to an
    /// already-installed shared transition. Any nonzero count blocks `HEAD`:
    /// the catalog must not leave a path while its cleanup has no durable
    /// pending/settled obligation to retry.
    pub cleanup_unlanded: usize,
    /// The first path-scoped source/transport failure that made ordinary work
    /// unlanded. The caller returns this exact error for durable park/retry
    /// classification instead of mistaking it for a guard conflict.
    pub source_error: Option<OrdinaryError>,
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

/// One complete paginated inventory walk. A walk that stops early (transport
/// failure, bounded listing exceeded) keeps the pages it saw but reports
/// `complete = false`: nothing may be inferred as deleted from it.
async fn inventory<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
) -> Result<(Vec<OrdinaryEntry>, bool), OrdinaryError> {
    let mut entries = Vec::new();
    let mut cursor: Option<OrdinaryCursor> = None;
    loop {
        let page = match ctx.remote.list_ordinary(cursor, ctx.cancel).await {
            Ok(page) => page,
            Err(error) => {
                // Cancellation ends the round, not the inventory walk. A
                // control-only first page must never turn a cancelled refresh
                // into an acknowledged, successful partial observation.
                if entries.is_empty() || matches!(error, RemoteError::Cancelled) {
                    return Err(error.into());
                }
                return Ok((entries, false));
            }
        };
        entries.extend(page.entries);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return Ok((entries, true)),
        }
    }
}

// ---------------------------------------------------------------------------
// Destination verification and staging
// ---------------------------------------------------------------------------

/// What checking the actual bytes at an exact key found. The check streams the
/// object in bounded chunks and hashes it; a body that does not match the
/// version its read was opened against is a transport violation, never a
/// quiet match.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum DestinationCheck {
    Matched(OrdinaryObject),
    Different(OrdinaryObject),
    Absent,
}

/// Verifies the actual bytes at one ordinary key against the expected
/// content. The verdict is one direct observation at one instant — the GET
/// itself: its 404 is the path-scoped disappearance of that exact key (the
/// listed-object race, isolated to this path) and is never a deletion proof
/// on its own. A malformed answer is never weakened into an absence: only
/// the ordinary GET's 404 maps to `Absent`, and every other invalid response
/// stays a hard failure.
pub(crate) async fn verify_destination<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    expected_size: u64,
    expected_sha256: &Sha256Digest,
) -> Result<DestinationCheck, OrdinaryError> {
    use hfdrive_publication::OrdinaryChunks;
    let mut read = match ctx.remote.open_ordinary(path, ctx.cancel).await {
        Ok(read) => read,
        // The GET found the key gone: one direct absence of this exact key at
        // this instant, isolated to this path. Only the ordinary GET's 404
        // maps here; a malformed body or any other invalid answer is still a
        // hard failure, whatever any earlier presence observation said.
        Err(RemoteError::RemoteContentUnavailable) => return Ok(DestinationCheck::Absent),
        Err(error) => return Err(error.into()),
    };
    let observed = OrdinaryObject {
        size: read.observed().size(),
        validator: read.observed().etag().as_str().to_owned(),
    };
    if observed.size != expected_size {
        // Size disagreement already proves different bytes; the read is
        // dropped unread (its stream is bounded by its own evidence).
        return Ok(DestinationCheck::Different(observed));
    }
    let mut hasher = sha2::Sha256::new();
    let mut total = 0u64;
    while let Some(chunk) = read.next_chunk(ctx.cancel).await? {
        total = total.saturating_add(chunk.len() as u64);
        hasher.update(&chunk);
    }
    if total != expected_size {
        return Err(OrdinaryError::Remote(RemoteError::InvalidResponse));
    }
    let digest = Sha256Digest::from_bytes(hasher.finalize().into());
    if digest == *expected_sha256 {
        Ok(DestinationCheck::Matched(observed))
    } else {
        Ok(DestinationCheck::Different(observed))
    }
}

/// Content evidence that one agreed path is settled on a read-only
/// connection. The cheap proof is the strong validator the agreement carries
/// from the GET that proved its digest; a changed validator falls back to
/// hashing the actual bytes. When the supplemental transport cannot read the
/// bytes, the native read-only content identity (or the recorded digest
/// evidence) decides — a size match alone is never evidence.
async fn settled_content<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    entry: &OrdinaryEntry,
    content: &AgreedContent,
    staging: Option<&StagingEvidence>,
) -> Result<bool, OrdinaryError> {
    match ctx
        .remote
        .observe_ordinary(path, ctx.cancel)
        .await
        .map_err(OrdinaryError::from)
    {
        Ok(Some(object))
            if object.size == content.size && object.validator == content.validator =>
        {
            Ok(true)
        }
        Ok(None) => Ok(false),
        Ok(Some(_)) => match verify_destination(ctx, path, content.size, &content.sha256).await {
            Ok(DestinationCheck::Matched(_)) => Ok(true),
            Ok(_) => Ok(false),
            // Only a missing supplemental transport falls back to identity
            // evidence; every other failure keeps its exact classification and
            // is never weakened into a settled verdict.
            Err(error) if unavailable(&error) => {
                Ok(settled_by_identity(ctx, entry, content, staging).await)
            }
            Err(error) if source_scoped(&error) => Ok(false),
            Err(error) => Err(error),
        },
        Err(error) if unavailable(&error) => {
            Ok(settled_by_identity(ctx, entry, content, staging).await)
        }
        Err(error) if source_scoped(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The unchanged verdict from evidence that needs no content read: the native
/// read-only content identity of the listed object equals the committed
/// version's own identity, or — with no identity reported — the listing state
/// is exactly the one the recorded digest proof relied on. A same-size change
/// always carries a different identity (or stamp) and is never mistaken for
/// unchanged; zero writes run anywhere.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeIdentity {
    Match,
    Different,
    Unproven,
}

/// Compares a reported native content ID with the committed version. `None`
/// means the service supplied no native ID; `Unproven` means it supplied one
/// but the committed version lookup failed, which must never fall back to a
/// timestamp match on a read-only connection.
async fn native_identity<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    entry: &OrdinaryEntry,
    content: &AgreedContent,
) -> Option<NativeIdentity> {
    native_version_identity(
        ctx,
        entry,
        content.size,
        &content.sha256,
        content.version_id,
    )
    .await
}

/// Binds one native content identity to the exact size, digest and Xet identity
/// of an immutable committed version. No supplemental object transport is
/// needed; a missing identity or version proof is not a match.
async fn native_content_identity<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    observed_size: u64,
    observed_content_id: Option<&str>,
    size: u64,
    sha256: &Sha256Digest,
    version_id: VersionId,
) -> Option<NativeIdentity> {
    let content_id = observed_content_id?;
    if observed_size != size {
        return Some(NativeIdentity::Different);
    }
    Some(
        match crate::sync::remote::version_object(ctx.remote, ctx.workspace, version_id, ctx.cancel)
            .await
        {
            Ok(object)
                if object.size == size
                    && object.sha256 == *sha256
                    && object.xet_file_id.as_str() == content_id =>
            {
                NativeIdentity::Match
            }
            Ok(_) => NativeIdentity::Different,
            Err(_) => NativeIdentity::Unproven,
        },
    )
}

async fn native_version_identity<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    entry: &OrdinaryEntry,
    size: u64,
    sha256: &Sha256Digest,
    version_id: VersionId,
) -> Option<NativeIdentity> {
    native_content_identity(
        ctx,
        entry.size,
        entry.content_id.as_deref(),
        size,
        sha256,
        version_id,
    )
    .await
}

/// Reobserves one exact key only when a cleanup instruction is finally
/// proved. Inventory captured before the agreement load is not cleanup proof.
async fn native_path_matches<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    size: u64,
    sha256: &Sha256Digest,
    version_id: VersionId,
) -> bool {
    let observed = match ctx.remote.observe_ordinary_native(path, ctx.cancel).await {
        Ok(observed) => observed,
        Err(_) => return false,
    };
    let Some(observed) = observed else {
        return false;
    };
    matches!(
        native_content_identity(
            ctx,
            observed.size,
            observed.content_id.as_deref(),
            size,
            sha256,
            version_id,
        )
        .await,
        Some(NativeIdentity::Match)
    )
}

async fn settled_by_identity<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    entry: &OrdinaryEntry,
    content: &AgreedContent,
    staging: Option<&StagingEvidence>,
) -> bool {
    if entry.size != content.size {
        return false;
    }
    match native_identity(ctx, entry, content).await {
        Some(NativeIdentity::Match) => true,
        Some(NativeIdentity::Different | NativeIdentity::Unproven) => false,
        None => {
            // No native identity: the recorded digest evidence — the exact
            // listing state the digest-proving observation relied on — is the
            // only remaining proof, and a missing stamp proves nothing.
            staging
                .and_then(|staging| staging.modified.as_deref())
                .is_some_and(|modified| entry.modified.as_deref() == Some(modified))
        }
    }
}

fn display_now() -> String {
    let unix_100ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| since.as_nanos() as i64 / 100)
        .unwrap_or(0);
    crate::sync::outbox::display_timestamp(unix_100ns + 116_444_736_000_000_000)
}

fn display_time(candidate: Option<&String>) -> String {
    match candidate {
        Some(value) if is_canonical_timestamp(value) => value.clone(),
        _ => display_now(),
    }
}

/// Streams one staged file's actual size and digest without buffering it.
/// The I/O error stays intact: recovery may treat an actual `NotFound` as a
/// registration that never created its file, but no other error is absence.
fn staged_file_digest(path: &Path) -> std::io::Result<(u64, Sha256Digest)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                total = total.saturating_add(read as u64);
                hasher.update(&buffer[..read]);
            }
            Err(error) => return Err(error),
        }
    }
    Ok((total, Sha256Digest::from_bytes(hasher.finalize().into())))
}

/// True when the staged file still holds exactly the recorded bytes.
fn staged_file_verifies(path: &Path, size: u64, sha256: &Sha256Digest) -> bool {
    staged_file_digest(path)
        .is_ok_and(|(actual_size, actual_sha256)| actual_size == size && actual_sha256 == *sha256)
}

fn create_staged_file(path: &Path) -> Result<std::fs::File, OrdinaryError> {
    // The staging area may not exist yet on the very first ordinary
    // download; it is created before the staged file, never after.
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            OrdinaryError::Remote(RemoteError::Rejected {
                detail: format!("staging directory could not be created: {error}"),
            })
        })?;
    }
    std::fs::File::create(path).map_err(|error| {
        OrdinaryError::Remote(RemoteError::Rejected {
            detail: format!("staging file could not be created: {error}"),
        })
    })
}

fn write_staged(file: &mut std::fs::File, chunk: &[u8]) -> Result<(), OrdinaryError> {
    use std::io::Write;
    file.write_all(chunk).map_err(|error| {
        OrdinaryError::Remote(RemoteError::Rejected {
            detail: format!("staging file could not be written: {error}"),
        })
    })
}

/// Makes the staged bytes durable before the snapshot row is marked Ready.
/// Without this, a power loss can leave durable metadata pointing at bytes
/// that never reached the disk.
fn sync_staged(file: &std::fs::File) -> Result<(), OrdinaryError> {
    file.sync_all().map_err(|error| {
        OrdinaryError::Remote(RemoteError::Rejected {
            detail: format!("staging file could not be flushed: {error}"),
        })
    })
}

/// Admits one ordinary staged source through the same account-wide byte
/// budget and staging-volume free-space floor as local captures. The guard is
/// held through snapshot completion (or failure cleanup), so durable and live
/// occupancy cannot be sampled apart by a concurrent capture.
fn staging_admission_error(error: crate::scheduler::StagingAdmissionError) -> OrdinaryError {
    match error {
        crate::scheduler::StagingAdmissionError::RetainedOccupancy(error) => {
            OrdinaryError::State(error)
        }
        crate::scheduler::StagingAdmissionError::Refused(
            crate::scheduler::ScheduleError::Cancelled,
        ) => OrdinaryError::Remote(RemoteError::Cancelled),
        crate::scheduler::StagingAdmissionError::Refused(_) => {
            // Admission is local, retryable backpressure. Keep this path
            // pending without turning a full staging budget into a permanent
            // remote/format failure.
            OrdinaryError::Remote(RemoteError::Transport)
        }
    }
}

/// Releases ordinary staged copies whose process stopped before either a path
/// agreement or an outbox row could claim them. Ready snapshots need their
/// operation binding; a Capturing snapshot is reclaimable only under the
/// ordinary-specific filename that proves its interrupted registration. Local
/// captures use the same snapshot table, so an active outbox operation or
/// snapshot reference is explicit ownership and is never reclaimed here. Both
/// the authoritative and proposed pre-CAS replacement bindings are owners.
/// Unbound/test Ready snapshots and every local Capturing row stay untouched.
///
/// This state-only entry point also serves offline missing-root unlink: an
/// ordinary registration whose file was never created is retired on an actual
/// `NotFound`. Every other file I/O error leaves the row untouched.
pub(crate) async fn reclaim_unowned_ordinary_snapshots(
    state: &hfdrive_state::AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    staging_dir: &Path,
) -> Result<bool, OrdinaryError> {
    let snapshots = state.list_snapshots(connection).await?;
    if !snapshots.iter().any(|snapshot| {
        (snapshot.status == hfdrive_state::SnapshotStatus::Ready && snapshot.operation_id.is_some())
            || (snapshot.status == hfdrive_state::SnapshotStatus::Capturing
                && snapshot.path
                    == ordinary_agreement::staged_path(staging_dir, snapshot.snapshot_id))
    }) {
        return Ok(false);
    }
    let rows = local_agreement_rows(state, connection).await?;
    let mut agreement_owned = BTreeSet::new();
    for row in rows.values() {
        if let Some(staging) = ordinary_agreement::decode_work(row)?.staging {
            for evidence in [Some(&staging), staging.pre_cas_replacement.as_deref()]
                .into_iter()
                .flatten()
            {
                if let Some(snapshot_id) = evidence.snapshot_id {
                    agreement_owned.insert(snapshot_id);
                }
            }
        }
    }
    let active = state.list_active_outbox(connection, u32::MAX).await?;
    let mut released = false;
    for snapshot in snapshots {
        let ordinary_path = ordinary_agreement::staged_path(staging_dir, snapshot.snapshot_id);
        let legacy_path = staging_dir.join(format!("{}.snap", snapshot.snapshot_id));
        // Only the ordinary-specific filename proves that a Capturing row is
        // an interrupted ordinary registration. A local capture can be in the
        // same begin -> bind window and always uses the legacy `.snap` name;
        // it is never reclaimed here. Ready rows retain the older recovery
        // rule, with active outbox/agreement ownership still taking priority.
        let interrupted_registration = snapshot.status == hfdrive_state::SnapshotStatus::Capturing
            && snapshot.path == ordinary_path;
        let ready_ordinary = snapshot.status == hfdrive_state::SnapshotStatus::Ready
            && snapshot.operation_id.is_some()
            && (snapshot.path == ordinary_path || snapshot.path == legacy_path);
        if (!interrupted_registration && !ready_ordinary)
            || agreement_owned.contains(snapshot.snapshot_id.as_uuid())
        {
            continue;
        }
        if active.iter().any(|entry| {
            entry.snapshot_id == Some(snapshot.snapshot_id)
                || snapshot
                    .operation_id
                    .is_some_and(|operation_id| entry.operation_id == operation_id)
        }) {
            continue;
        }
        if interrupted_registration {
            // Registration precedes file creation and the first streamed
            // byte. A real NotFound therefore needs no physical digest: the
            // empty digest only bridges the row to the normal retirement
            // ladder and is never exposed as a verified source. A partial
            // file uses its actual digest the same way. Any other I/O error
            // is not absence and leaves the registration recoverable.
            let (size, sha256) = match staged_file_digest(&snapshot.path) {
                Ok(digest) => digest,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    (0, Sha256Digest::of(b""))
                }
                Err(_) => continue,
            };
            state
                .complete_snapshot(connection, snapshot.snapshot_id, size, sha256)
                .await?;
        }
        ordinary_agreement::retire_staged_snapshot(
            state,
            connection,
            *snapshot.snapshot_id.as_uuid(),
        )
        .await;
        if state
            .snapshot(connection, snapshot.snapshot_id)
            .await?
            .is_some_and(|row| {
                matches!(
                    row.status,
                    hfdrive_state::SnapshotStatus::Consumed
                        | hfdrive_state::SnapshotStatus::Released
                )
            })
        {
            released = true;
        }
    }
    Ok(released)
}

async fn admit_staging<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    class: WorkClass,
    bytes: u64,
) -> Result<crate::scheduler::StagingAdmission, OrdinaryError> {
    match ctx
        .scheduler
        .staging_admission(
            class,
            *ctx.connection.as_uuid(),
            ctx.staging_dir,
            bytes,
            crate::sync::capture::retained_staging_bytes(ctx.state),
            ctx.cancel,
        )
        .await
    {
        Ok(admission) => Ok(admission),
        Err(crate::scheduler::StagingAdmissionError::Refused(
            crate::scheduler::ScheduleError::Cancelled,
        )) => Err(OrdinaryError::Remote(RemoteError::Cancelled)),
        Err(crate::scheduler::StagingAdmissionError::Refused(_)) => {
            // A Ready ordinary snapshot with no durable owner can otherwise
            // deadlock a one-file budget forever after an interruption. Retry
            // admission only after such a snapshot was actually reclaimed.
            if !reclaim_unowned_ordinary_snapshots(ctx.state, ctx.connection, ctx.staging_dir)
                .await?
            {
                return Err(OrdinaryError::Remote(RemoteError::Transport));
            }
            ctx.scheduler
                .staging_admission(
                    class,
                    *ctx.connection.as_uuid(),
                    ctx.staging_dir,
                    bytes,
                    crate::sync::capture::retained_staging_bytes(ctx.state),
                    ctx.cancel,
                )
                .await
                .map_err(staging_admission_error)
        }
        Err(error) => Err(staging_admission_error(error)),
    }
}

/// Cleans a failed ordinary staging attempt. Before `begin_snapshot` there is
/// only a partial file to remove; afterwards a `Capturing` row is completed
/// only so it can immediately walk the normal retirement ladder. Either way
/// the partial bytes and live occupancy return to baseline.
async fn cleanup_staging_failure<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    snapshot_id: SnapshotId,
    staged_path: &Path,
    registered: bool,
    size: u64,
    sha256: Sha256Digest,
) {
    if registered {
        // `Ready` is only a bridge to the ordinary retirement ladder here;
        // completion is idempotently refused if another path already reached
        // it, and retirement below handles that state as well.
        let _ = ctx
            .state
            .complete_snapshot(ctx.connection, snapshot_id, size, sha256)
            .await;
        ordinary_agreement::retire_staged_snapshot(
            ctx.state,
            ctx.connection,
            *snapshot_id.as_uuid(),
        )
        .await;
    } else if let Err(error) = std::fs::remove_file(staged_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, snapshot = %snapshot_id.as_uuid(), "partial ordinary staging file could not be removed");
    }
}

/// Streams one ordinary object to a durable staging file, hashing while
/// downloading. The staged file is bound to a durable snapshot row before any
/// upload so an interrupted import resumes the same staged work.
async fn stage_download<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    evidence: &mut StagingEvidence,
) -> Result<StableSnapshot, OrdinaryError> {
    use hfdrive_publication::OrdinaryChunks;
    // Resume: a durable staged file that still verifies is reused as-is.
    if let Some(snapshot_id) = evidence.snapshot_id {
        let snapshot_id = SnapshotId::from_uuid(snapshot_id).expect("a UUID is never nil");
        if let Ok(Some(row)) = ctx.state.snapshot(ctx.connection, snapshot_id).await
            && let (Some(size), Some(sha256)) = (row.size, row.sha256)
            && staged_file_verifies(&row.path, size, &sha256)
        {
            return Ok(StableSnapshot {
                snapshot_id,
                upload_id: UploadId::from_uuid(evidence.upload_id).expect("a UUID is never nil"),
                path: row.path,
                size,
                sha256,
            });
        }
    }
    let snapshot_id = SnapshotId::new();
    let staged_path = ordinary_agreement::staged_path(ctx.staging_dir, snapshot_id);
    let mut read = ctx.remote.open_ordinary(path, ctx.cancel).await?;
    let observed_size = read.observed().size();
    let _admission = admit_staging(ctx, WorkClass::BackgroundScan, observed_size).await?;
    let mut hasher = sha2::Sha256::new();
    let mut total = 0u64;
    let mut registered = false;
    let mut completed_sha256 = None;
    let outcome: Result<(), OrdinaryError> = async {
        // Ownership is durable before the first byte is written. A process
        // stop anywhere in the stream therefore leaves a discoverable
        // ordinary Capturing row, never an unregistered `.ordinary.snap`.
        ctx.state
            .begin_snapshot(ctx.connection, snapshot_id, staged_path.clone())
            .await?;
        registered = true;
        let operation =
            OperationId::from_uuid(evidence.operation_id).map_err(|_| OrdinaryError::Format)?;
        ctx.state
            .bind_snapshot_operation(ctx.connection, snapshot_id, operation)
            .await?;
        let mut file = create_staged_file(&staged_path)?;
        while let Some(chunk) = read.next_chunk(ctx.cancel).await? {
            total = total.saturating_add(chunk.len() as u64);
            hasher.update(&chunk);
            write_staged(&mut file, &chunk)?;
        }
        if total != observed_size {
            return Err(OrdinaryError::Remote(RemoteError::InvalidResponse));
        }
        let sha256 = Sha256Digest::from_bytes(hasher.clone().finalize().into());
        sync_staged(&file)?;
        drop(file);
        completed_sha256 = Some(sha256);
        ctx.state
            .complete_snapshot(ctx.connection, snapshot_id, total, sha256)
            .await?;
        Ok(())
    }
    .await;
    if let Err(error) = outcome {
        cleanup_staging_failure(
            ctx,
            snapshot_id,
            &staged_path,
            registered,
            total,
            Sha256Digest::from_bytes(hasher.finalize().into()),
        )
        .await;
        return Err(error);
    }
    let sha256 = completed_sha256.expect("a successful download completed its snapshot digest");
    evidence.snapshot_id = Some(*snapshot_id.as_uuid());
    Ok(StableSnapshot {
        snapshot_id,
        upload_id: UploadId::from_uuid(evidence.upload_id).expect("a UUID is never nil"),
        path: staged_path,
        size: total,
        sha256,
    })
}

/// Materializes retained managed payload bytes into a durable staged file so
/// the guarded ordinary write can stream them. The retained object is never
/// re-uploaded; only its bytes are staged locally as the write source.
async fn stage_retained<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    object: &ObjectRef,
    evidence: &mut StagingEvidence,
) -> Result<StableSnapshot, OrdinaryError> {
    if evidence.object.as_ref() == Some(object)
        && let Some(snapshot_id) = evidence.snapshot_id
    {
        let snapshot_id = SnapshotId::from_uuid(snapshot_id).expect("a UUID is never nil");
        if let Ok(Some(row)) = ctx.state.snapshot(ctx.connection, snapshot_id).await
            && let (Some(size), Some(sha256)) = (row.size, row.sha256)
            && staged_file_verifies(&row.path, size, &sha256)
        {
            return Ok(StableSnapshot {
                snapshot_id,
                upload_id: object.key.upload_id(),
                path: row.path,
                size,
                sha256,
            });
        }
    }
    let snapshot_id = SnapshotId::new();
    let staged_path = ordinary_agreement::staged_path(ctx.staging_dir, snapshot_id);
    let _admission = admit_staging(ctx, WorkClass::LocalEdit, object.size).await?;
    let mut hasher = sha2::Sha256::new();
    let mut total = 0u64;
    let mut registered = false;
    let outcome: Result<(), OrdinaryError> = async {
        // As for downloads, the durable row precedes every partial byte so
        // restart reclamation can account for and physically release it.
        ctx.state
            .begin_snapshot(ctx.connection, snapshot_id, staged_path.clone())
            .await?;
        registered = true;
        let operation =
            OperationId::from_uuid(evidence.operation_id).map_err(|_| OrdinaryError::Format)?;
        ctx.state
            .bind_snapshot_operation(ctx.connection, snapshot_id, operation)
            .await?;
        let mut file = create_staged_file(&staged_path)?;
        if object.size > 0 {
            let range = hfdrive_core::storage::ByteRange::new(0, object.size, object.size)
                .map_err(|_| OrdinaryError::Remote(RemoteError::InvalidResponse))?;
            let mut reader = ctx
                .remote
                .open_range(object, range, ctx.scheduler.range_cache(), ctx.cancel)
                .await?;
            loop {
                match reader.next_chunk(ctx.cancel).await {
                    Ok(Some(chunk)) => {
                        total = total.saturating_add(chunk.len() as u64);
                        hasher.update(&chunk);
                        write_staged(&mut file, &chunk)?;
                    }
                    Ok(None) => break,
                    Err(error) => {
                        reader.cancel();
                        return Err(error.into());
                    }
                }
            }
        }
        if total != object.size {
            return Err(OrdinaryError::Remote(RemoteError::InvalidResponse));
        }
        let sha256 = Sha256Digest::from_bytes(hasher.clone().finalize().into());
        if sha256 != object.sha256 {
            return Err(OrdinaryError::SourceChanged);
        }
        sync_staged(&file)?;
        drop(file);
        ctx.state
            .complete_snapshot(ctx.connection, snapshot_id, total, sha256)
            .await?;
        Ok(())
    }
    .await;
    if let Err(error) = outcome {
        cleanup_staging_failure(
            ctx,
            snapshot_id,
            &staged_path,
            registered,
            total,
            Sha256Digest::from_bytes(hasher.finalize().into()),
        )
        .await;
        return Err(error);
    }
    evidence.snapshot_id = Some(*snapshot_id.as_uuid());
    evidence.object = Some(object.clone());
    Ok(StableSnapshot {
        snapshot_id,
        upload_id: object.key.upload_id(),
        path: staged_path,
        size: total,
        sha256: object.sha256,
    })
}

/// Maps one journal failure to the ordinary failure classification.
fn journal_error(error: crate::sync::publish::PublishError) -> OrdinaryError {
    use crate::sync::publish::PublishError;
    match error {
        PublishError::Remote(error) => OrdinaryError::Remote(error),
        PublishError::State(error) => OrdinaryError::State(error),
        PublishError::Ordinary(error) => error,
        _ => OrdinaryError::Format,
    }
}

/// Retains verified staged bytes under `.hfdrive/objects/<upload-id>` through
/// the existing durable native checkpoints (ingest -> CAS commit -> bind).
/// Every checkpoint is journaled before the next external boundary, so an
/// interrupted retain resumes the same chain under the same operation
/// identity and never rebinds an immutable key.
async fn retain<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    snapshot: &StableSnapshot,
    operation: OperationId,
) -> Result<ObjectRef, OrdinaryError> {
    let mut journal = crate::sync::publish::load_journal(ctx.state, ctx.connection, operation)
        .await
        .map_err(journal_error)?;
    if journal.ingested.is_none() && journal.cas_committed.is_none() {
        let _permit = ctx
            .scheduler
            .acquire_upload(WorkClass::LocalEdit, *ctx.connection.as_uuid(), ctx.cancel)
            .await
            .map_err(|error| match error {
                crate::scheduler::ScheduleError::Cancelled => {
                    OrdinaryError::Remote(RemoteError::Cancelled)
                }
                _ => OrdinaryError::Remote(RemoteError::Transport),
            })?;
        journal.ingested = Some(ctx.remote.ingest_payload(snapshot, ctx.cancel).await?);
        if let Err(error) = crate::sync::publish::save_journal(
            ctx.state,
            ctx.connection,
            operation,
            &journal,
            TransferState::InProgress,
        )
        .await
        {
            // The stage handed its live SDK session to the park: settle it —
            // aborting (and draining) unless it is quiescent — before this
            // failure unwinds and the provider permit is released. This is
            // the same checkpoint-save-and-settle operation the publisher
            // runs on its own failed handoff.
            ctx.remote.settle_parked_ingest(snapshot).await;
            return Err(journal_error(error));
        }
    }
    if journal.cas_committed.is_none() {
        let ingested = journal.ingested.as_ref().ok_or(OrdinaryError::Format)?;
        journal.cas_committed = Some(
            ctx.remote
                .commit_payload_cas(snapshot, ingested, ctx.cancel)
                .await?,
        );
        crate::sync::publish::save_journal(
            ctx.state,
            ctx.connection,
            operation,
            &journal,
            TransferState::InProgress,
        )
        .await
        .map_err(journal_error)?;
    }
    let committed = journal
        .cas_committed
        .as_ref()
        .ok_or(OrdinaryError::Format)?;
    let object = ctx
        .remote
        .bind_payload(snapshot, committed, ctx.cancel)
        .await?;
    crate::sync::publish::save_journal(
        ctx.state,
        ctx.connection,
        operation,
        &journal,
        TransferState::Succeeded,
    )
    .await
    .map_err(journal_error)?;
    Ok(object)
}

// ---------------------------------------------------------------------------
// The ordinary pass: inventory + observations -> verified catalog deltas
// ---------------------------------------------------------------------------

fn agreed_item_id(agreed: &AgreedState) -> ItemId {
    match agreed {
        AgreedState::Present(content) => content.item_id,
        AgreedState::Deleted(deletion) => deletion.item_id,
    }
}

/// True when the loaded agreement carries a pending transition that is
/// **another device's** work in flight (not this device's own observed
/// operation). Such a transition is never superseded by this pass: a create
/// may only fill an absence (or lose its guard), and the peer's recovery
/// record — the durable identity and evidence it resumes and settles from —
/// must stay intact whatever the write's outcome.
fn peer_in_flight(previous: Option<&AgreementWork>) -> bool {
    previous.is_some_and(|work| {
        work.record
            .pending
            .as_ref()
            .is_some_and(|pending| !ordinary_agreement::observed_by_us(work, pending))
    })
}

/// True when the connection cannot serve ordinary work at all (no
/// supplemental publication capability yet). Such a pass leaves its drift
/// pending and retried instead of failing unrelated catalog work; nothing is
/// ever claimed current.
fn unavailable(error: &OrdinaryError) -> bool {
    matches!(
        error,
        OrdinaryError::Remote(RemoteError::ReadOnly | RemoteError::StorageSetupRequired)
    )
}

/// True when the failure is scoped to one path's staged or retained source
/// (its bytes changed or vanished mid-transition) or to a transient
/// transport failure under that one step: the path stays pending and is
/// retried while the rest of the pass keeps its ready work. A later import's
/// retain failure never discards the deltas already verified.
fn source_scoped(error: &OrdinaryError) -> bool {
    matches!(
        error,
        OrdinaryError::SourceChanged
            | OrdinaryError::Remote(
                RemoteError::SourceChanged
                    | RemoteError::RemoteContentUnavailable
                    | RemoteError::Transport
            )
    )
}

/// Loads one path's agreement like [`ordinary_agreement::load`], carrying
/// this device's own recorded digest evidence across the load. `load` retires
/// staging no **pending** transition owns, which would also drop a settled
/// transition's recorded proof stamp — the exact listing state its digest
/// proof relied on, preserved at settlement — and with it the evidence later
/// passes prove unchanged bytes with. The evidence is read from the durable
/// mirror before the load re-mirrors the record forward and carried back
/// under the record's own settled operation identity, minus the transfer
/// artifacts settlement already retired. Evidence naming any other operation
/// is dead staging and stays retired. The carry-over writes only this
/// device's mirror: never a shared record, a user key or a remote byte.
async fn load_agreement<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
) -> Result<Option<AgreementWork>, OrdinaryError> {
    let recorded = match ctx
        .state
        .path_agreement(ctx.connection, path.clone())
        .await?
    {
        Some(row) => ordinary_agreement::decode_work(&row)?.staging,
        None => None,
    };
    let work = ordinary_agreement::load(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        ctx.cancel,
    )
    .await?;
    let Some(work) = work else {
        return Ok(None);
    };
    let Some(recorded) = recorded else {
        return Ok(Some(work));
    };
    let settled_operation = match &work.record.agreed {
        AgreedState::Present(content) => content.revision,
        AgreedState::Deleted(deletion) => deletion.revision,
    };
    if work.staging.is_some() || *settled_operation.as_uuid() != recorded.operation_id {
        return Ok(Some(work));
    }
    let carried = StagingEvidence {
        snapshot_id: None,
        object: None,
        pre_cas_placeholder: false,
        pre_cas_journal: false,
        pre_cas_replacement: None,
        ..recorded
    };
    ordinary_agreement::record_staging(ctx.state, ctx.connection, path, &work, &carried)
        .await
        .map(Some)
}

async fn local_agreement_rows(
    state: &hfdrive_state::AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
) -> Result<BTreeMap<OrdinaryPath, hfdrive_state::PathAgreementWorkRow>, OrdinaryError> {
    let mut rows = BTreeMap::new();
    let mut after = None;
    loop {
        let page = state.list_path_agreements(connection, after, 200).await?;
        let end = page.len() < 200;
        for row in page {
            after = Some(row.row.path_hash);
            rows.insert(row.row.path.clone(), row);
        }
        if end {
            break;
        }
    }
    Ok(rows)
}

/// Chooses the deterministic ordinary conflict path for a remote object whose
/// exact key is occupied by a local item that is not committed yet. The local
/// item keeps its path; the Hub bytes are imported at this conflict path and
/// published there, so both versions survive as separate ordinary objects.
fn conflict_copy_path<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    source: &OrdinaryPath,
    local_item: ItemId,
    committed: &Occupancy,
    tree: &OrdinaryTree,
    rows: &BTreeMap<OrdinaryPath, hfdrive_state::PathAgreementWorkRow>,
) -> Option<OrdinaryPath> {
    let conflict_id = hfdrive_core::ids::ConflictId::from_uuid(uuid::Uuid::new_v5(
        local_item.as_uuid(),
        source.as_str().as_bytes(),
    ))
    .ok()?;
    let parent = source.parent();
    for name in hfdrive_core::reconcile::ConflictNames::new(source.name(), conflict_id) {
        let candidate = match &parent {
            Some(parent) => parent.join(&name).ok()?,
            None => OrdinaryPath::new(name).ok()?,
        };
        let derived = ordinary_item_id(ctx.workspace, &candidate);
        let ours = committed
            .get(&candidate)
            .is_some_and(|state| state.item_id == derived)
            || rows
                .get(&candidate)
                .and_then(|row| ordinary_agreement::decode_work(row).ok())
                .is_some_and(|work| match work.record.agreed {
                    AgreedState::Present(content) => content.item_id == derived,
                    AgreedState::Deleted(deletion) => deletion.item_id == derived,
                });
        if !ours
            && (tree.files.contains_key(&candidate)
                || rows.contains_key(&candidate)
                || committed.get(&candidate).is_some()
                || ctx.local_paths.contains_key(&candidate)
                || ctx.root.join(candidate.as_str()).exists())
        {
            continue;
        }
        return Some(candidate);
    }
    None
}

/// The exact manual Hub actions still outstanding in this device's local
/// path-agreement rows: every mirrored record whose pending transition
/// carries its exact manual action. Counting the durable rows — never this
/// pass's fresh requests — keeps the count meaningful on every round and on
/// read-only connections.
pub(crate) async fn manual_action_rows(
    state: &hfdrive_state::AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
) -> Result<usize, OrdinaryError> {
    let mut manual = 0;
    for row in local_agreement_rows(state, connection).await?.values() {
        if ordinary_agreement::decode_work(row)?
            .record
            .pending
            .as_ref()
            .is_some_and(|pending| pending.manual_action.is_some())
        {
            manual += 1;
        }
    }
    Ok(manual)
}

/// Runs one ordinary pass over the remote bucket tree and the per-path
/// agreements, importing verified ordinary deltas into the planned overlay,
/// and reports the outstanding exact manual Hub actions of the durable rows.
///
/// Read-only connections observe only: no import, no shared agreement-record
/// write and no ordinary write ever runs, and unabsorbed drift stays pending.
/// The local mirror only carries this device's own recorded evidence forward.
pub(crate) async fn collect_ordinary<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    committed: &CatalogView,
) -> Result<OrdinaryOverlay, OrdinaryError> {
    // The pass is boxed: `run_round` already embeds a very large async state
    // machine in the caller's stack, and keeping this pass inline as well has
    // overflowed a test thread's stack in debug builds.
    let mut overlay = Box::pin(collect_ordinary_pass(ctx, committed)).await?;
    // The manual count is durable row state read after the pass settled its
    // decisions, so an observed removal drops its count in the round that
    // settles it and an inventory failure never hides outstanding actions.
    overlay.manual = manual_action_rows(ctx.state, ctx.connection).await?;
    Ok(overlay)
}

async fn collect_ordinary_pass<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    committed: &CatalogView,
) -> Result<OrdinaryOverlay, OrdinaryError> {
    let mut overlay = OrdinaryOverlay::default();
    let (entries, complete) = match inventory(ctx).await {
        Ok(inventory) => inventory,
        Err(error) if unavailable(&error) => {
            overlay.drift += 1;
            overlay.complete_inventory = false;
            return Ok(overlay);
        }
        Err(error) => return Err(error),
    };
    overlay.complete_inventory = complete;
    let tree = classify_inventory(&entries);
    overlay.conflicts.extend(tree.conflicts.iter().cloned());
    // Colliding inventory entries — including collisions with implicit and
    // committed directories — are quarantined from the mutation plan,
    // surfaced by exact path, while unrelated ready work proceeds.
    let mut committed_paths = Occupancy::from_view(committed, ctx.root_item)?;
    overlay.quarantined = quarantined_entries(&tree, &committed_paths);

    // Classified **file** entries by exact key: the cheap (size, stamp) filter
    // and the guard collection never see a raw directory entry — a directory
    // is structure and can never name a file's guard or be imported as one.
    let mut by_file: std::collections::HashMap<&str, &OrdinaryEntry> =
        std::collections::HashMap::new();
    for entry in &entries {
        if !entry.is_file || entry.key.ends_with('/') {
            continue;
        }
        if let Ok(candidate) = OrdinaryPath::new(entry.key.clone())
            && tree.files.contains_key(&candidate)
        {
            by_file.insert(entry.key.as_str(), entry);
        }
    }

    let rows = local_agreement_rows(ctx.state, ctx.connection).await?;

    if !ctx.writable {
        // Zero remote mutations: the pass counts unabsorbed drift and stops.
        // No import, no shared agreement record, no ordinary write — the local
        // mirror only carries this device's own recorded evidence forward.
        // Drift is decided on content evidence — a size match alone never
        // proves a settled path — and a settled tombstone never drifts.
        for (path, size) in &tree.files {
            let work = match load_agreement(ctx, path).await {
                Ok(work) => work,
                Err(error) if unavailable(&error) => {
                    overlay.drift += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let work = match work {
                Some(work)
                    if work.record.pending.as_ref().is_some_and(|pending| {
                        matches!(
                            pending.kind,
                            TransitionKind::Delete | TransitionKind::RenameCleanup
                        )
                    }) =>
                {
                    Some(revalidate_read_only_removal(ctx, path, &work, &committed_paths).await?)
                }
                work => work,
            };
            let settled = match work.as_ref() {
                // An unfinished transition is never claimed current, whatever
                // the listing says about its size.
                Some(work)
                    if work.record.pending.is_none()
                        && !work
                            .staging
                            .as_ref()
                            .is_some_and(|staging| staging.pre_cas_journal) =>
                {
                    match &work.record.agreed {
                        AgreedState::Present(content) if content.size == *size => {
                            match by_file.get(path.as_str()).copied() {
                                Some(entry) => {
                                    settled_content(
                                        ctx,
                                        path,
                                        entry,
                                        content,
                                        work.staging.as_ref(),
                                    )
                                    .await?
                                }
                                None => false,
                            }
                        }
                        _ => false,
                    }
                }
                _ => false,
            };
            if !settled {
                overlay.drift += 1;
            }
        }
        for (path, state) in committed_paths.iter() {
            if tree.files.contains_key(path) || state.kind != ItemKind::File {
                // Listed keys are counted above; directories are implicit
                // structure with no ordinary-key obligations.
                continue;
            }
            if !state.deleted {
                // A live catalog file the listing does not carry stays
                // pending until a writable connection directly observes its
                // key. Its pending cleanup still enters the normal pending-
                // path pass: an unlisted source is unproven, never a deletion
                // inferred from the listing, and any visible instruction is
                // withdrawn locally while the shared transition remains.
                let work = match load_agreement(ctx, path).await {
                    Ok(work) => work,
                    Err(error) if unavailable(&error) => {
                        overlay.drift += 1;
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if let Some(work) = work
                    && work.record.pending.as_ref().is_some_and(|pending| {
                        matches!(
                            pending.kind,
                            TransitionKind::Delete | TransitionKind::RenameCleanup
                        )
                    })
                {
                    revalidate_read_only_removal(ctx, path, &work, &committed_paths).await?;
                }
                overlay.drift += 1;
                continue;
            }
            // A settled tombstone (agreed deleted, nothing pending) is
            // current and never drifts; an unfinished one — a manual removal
            // still outstanding, a settle not yet proven — stays pending.
            let settled = match load_agreement(ctx, path).await {
                Ok(work) => {
                    // The directly observed absence plus the committed
                    // tombstone settle the removal locally first — a read-only
                    // device converges here without ever writing remotely.
                    let work = match settle_read_only_removal(
                        ctx,
                        path,
                        work.as_ref(),
                        &committed_paths,
                        complete,
                    )
                    .await?
                    {
                        Some(settled) => Some(settled),
                        None => match work {
                            Some(work)
                                if work.record.pending.as_ref().is_some_and(|pending| {
                                    matches!(
                                        pending.kind,
                                        TransitionKind::Delete | TransitionKind::RenameCleanup
                                    )
                                }) =>
                            {
                                Some(
                                    revalidate_read_only_removal(
                                        ctx,
                                        path,
                                        &work,
                                        &committed_paths,
                                    )
                                    .await?,
                                )
                            }
                            work => work,
                        },
                    };
                    match work.as_ref() {
                        Some(work) => {
                            work.record.pending.is_none()
                                && !work
                                    .staging
                                    .as_ref()
                                    .is_some_and(|staging| staging.pre_cas_journal)
                                && matches!(work.record.agreed, AgreedState::Deleted(_))
                        }
                        None => true,
                    }
                }
                Err(error) if unavailable(&error) => false,
                Err(error) => return Err(error),
            };
            if !settled {
                overlay.drift += 1;
            }
        }
        // A manually removed old name leaves both the listing and the
        // committed catalog. Every agreement row is still reloaded: a settled
        // local mirror is not proof that the shared record stayed unchanged,
        // and a peer may install new pending work at this old name. Skipping
        // settled rows would hide that work behind zero local pending counts.
        for row in rows.values() {
            let path = &row.row.path;
            let catalog_file = committed_paths
                .get(path)
                .is_some_and(|state| state.kind == ItemKind::File);
            if tree.files.contains_key(path) || catalog_file {
                continue;
            }
            let work = match load_agreement(ctx, path).await {
                Ok(work) => work,
                Err(error) if unavailable(&error) => {
                    overlay.drift += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            // The directly observed absence plus the identity's committed
            // tombstone or live move destination settle the removal locally
            // first — a read-only device converges here without ever writing
            // remotely. A listing gap alone settles nothing.
            let work = match settle_read_only_removal(
                ctx,
                path,
                work.as_ref(),
                &committed_paths,
                complete,
            )
            .await?
            {
                Some(settled) => Some(settled),
                None => match work {
                    Some(work)
                        if work.record.pending.as_ref().is_some_and(|pending| {
                            matches!(
                                pending.kind,
                                TransitionKind::Delete | TransitionKind::RenameCleanup
                            )
                        }) =>
                    {
                        Some(
                            revalidate_read_only_removal(ctx, path, &work, &committed_paths)
                                .await?,
                        )
                    }
                    work => work,
                },
            };
            let settled = work.is_some_and(|work| {
                work.record.pending.is_none()
                    && !work
                        .staging
                        .as_ref()
                        .is_some_and(|staging| staging.pre_cas_journal)
                    && matches!(work.record.agreed, AgreedState::Deleted(_))
            });
            if !settled {
                overlay.drift += 1;
            }
        }
        return Ok(overlay);
    }

    // A Hub object whose exact key is occupied by a local item that is not
    // committed yet must not merge into that item: the planner would pick the
    // local Create and overwrite the Hub bytes. Import the remote object at a
    // deterministic conflict key instead; the local item keeps its path, and
    // both versions become ordinary objects. A local item already committed
    // at the path is a normal remote edit and follows the agreement path.
    let mut redirects: BTreeMap<OrdinaryPath, OrdinaryPath> = BTreeMap::new();
    let mut redirected_sources: BTreeSet<OrdinaryPath> = BTreeSet::new();
    for source in tree.files.keys() {
        let Some(local_item) = ctx.local_paths.get(source).copied() else {
            continue;
        };
        if ctx.deferred_paths.contains(source) {
            // The local bytes are still being captured; the ordinary import
            // is deferred with them. Decide identity/conflict once the
            // capture is bound, so identical bytes adopt without a copy.
            continue;
        }
        if let Some(entry) = by_file.get(source.as_str())
            && let Some((size, content_id)) = ctx.local_content.get(&local_item)
            && entry.size == *size
            && entry.content_id.as_deref() == Some(content_id.as_str())
        {
            // The local create already holds exactly the Hub bytes. Let the
            // normal adoption path merge it into the local item instead of
            // minting a conflict copy.
            continue;
        }
        if committed_paths.live_at(source).is_some() {
            // The catalog already owns this path: the core planner resolves
            // the local create/move against that committed item, including
            // its conflict copy. Redirecting here would create a second
            // conflict identity for the same collision.
            continue;
        }
        if let Some(conflict) =
            conflict_copy_path(ctx, source, local_item, &committed_paths, &tree, &rows)
        {
            redirects.insert(conflict, source.clone());
            redirected_sources.insert(source.clone());
        } else {
            // No conflict name is available: keep both sides untouched and
            // block the local item's own key write, which would otherwise
            // overwrite the Hub object without a preserved copy.
            redirected_sources.insert(source.clone());
            overlay.deferred.insert(local_item);
            overlay.drift += 1;
            overlay.conflicts.push(OrdinaryConflict {
                key: source.as_str().to_owned(),
                kind: OrdinaryConflictKind::CaseCollision {
                    with: "no free conflict name is available for the Hub object".to_owned(),
                },
            });
        }
    }

    // Candidate paths: every listed ordinary file, every agreement record and
    // every live catalog path (a published file whose key must exist), plus
    // this pass's conflict copies.
    let mut candidates: BTreeSet<OrdinaryPath> = tree.files.keys().cloned().collect();
    candidates.extend(rows.keys().cloned());
    candidates.extend(committed_paths.keys().cloned());
    candidates.extend(redirects.keys().cloned());

    // Keep the committed identity/content proof immutable. The working index
    // below is overlaid with verified imports as collection visits paths, but
    // a rename cleanup's intended destination is the content HEAD committed —
    // never a peer replacement imported earlier in this same pass.
    let historical_paths = committed_paths.clone();
    // The working path/identity map overlay ops are built against: the
    // committed catalog plus this pass's already-built deltas.
    let mut paths = std::mem::take(&mut committed_paths);
    for path in candidates {
        if redirected_sources.contains(&path) {
            // Its bytes are imported at the conflict path below.
            continue;
        }
        if ctx.deferred_paths.contains(&path) {
            // A local create/edit at this path is still being captured. Do
            // not import the remote object yet: the planner has no local
            // content to merge it against, and applying it would replace the
            // file the capture must read.
            overlay.drift += 1;
            continue;
        }
        if overlay.quarantined.contains(&path) {
            // Quarantine skips the source and destination reproof that would
            // normally withdraw a stale cleanup instruction. Suppress the
            // durable status projection first: following a saved request to
            // remove a replaced source could delete bytes that were never
            // preserved at the rename destination. This is mirror-only; the
            // shared recovery record remains untouched until reproof resumes.
            if let Some(row) = rows.get(&path) {
                let recorded = ordinary_agreement::decode_work(row)?;
                if recorded.record.pending.as_ref().is_some_and(|pending| {
                    matches!(
                        pending.kind,
                        TransitionKind::Delete | TransitionKind::RenameCleanup
                    ) && pending.manual_action.is_some()
                }) {
                    ordinary_agreement::mirror_manual_action(
                        ctx.state,
                        ctx.connection,
                        &path,
                        &recorded,
                        None,
                    )
                    .await?;
                }
            }
            // A colliding entry never joins the mutation plan; it stays
            // pending with its exact conflict surfaced at its exact path.
            if !overlay
                .conflicts
                .iter()
                .any(|conflict| conflict.key == path.as_str())
            {
                overlay.conflicts.push(OrdinaryConflict {
                    key: path.as_str().to_owned(),
                    kind: OrdinaryConflictKind::FileDirectory {
                        with: "the directory component sharing this exact name".to_owned(),
                    },
                });
            }
            overlay.drift += 1;
            continue;
        }
        let entry = match redirects.get(&path) {
            Some(source) => by_file.get(source.as_str()).copied(),
            None => by_file.get(path.as_str()).copied(),
        };
        let state = paths.get(&path).cloned();
        // Decisions are never made against a stale mirror: every candidate's
        // shared record is re-read and re-mirrored before it is stepped, so a
        // transition another device advanced or settled is always observed.
        let work = match load_agreement(ctx, &path).await {
            Ok(work) => work,
            Err(error) if unavailable(&error) => {
                overlay.drift += 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        match step_path(
            ctx,
            &path,
            entry,
            work,
            state,
            complete,
            &historical_paths,
            &mut paths,
            &mut overlay,
        )
        .await
        {
            Ok(()) => {}
            // A CAS race on the path's agreement record (a peer installed its
            // own transition after this decision) replans instead of
            // overwriting it.
            Err(OrdinaryError::Stale) => overlay.drift += 1,
            // One path's staged/retained source failing (or one path
            // unservable yet) never blocks the ready work of the rest of the
            // pass: the failed path stays pending and the ready subset
            // commits.
            Err(error) if unavailable(&error) || source_scoped(&error) => overlay.drift += 1,
            Err(error) => return Err(error),
        }
    }
    // A local create at a redirected source path must replace the peer key
    // it collided with, not race it as an expected absence. The conflict
    // copy's durable staging evidence carries the source key's validator;
    // reuse it only after the conflict import has settled far enough to own
    // the source bytes.
    for (conflict, source) in &redirects {
        if overlay.guards.contains_key(source) {
            continue;
        }
        let Some(work) = load_agreement(ctx, conflict).await? else {
            continue;
        };
        let Some(staging) = work.staging.as_ref() else {
            continue;
        };
        let (Some(size), Some(sha256), Some(validator)) = (
            staging.source_size,
            staging.source_sha256,
            staging.source_validator.clone(),
        ) else {
            continue;
        };
        overlay.guards.insert(
            source.clone(),
            Some(DestinationEvidence {
                size,
                sha256,
                validator,
            }),
        );
    }
    Ok(overlay)
}

#[allow(clippy::too_many_arguments)]
async fn step_path<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    listed: Option<&OrdinaryEntry>,
    work: Option<AgreementWork>,
    committed: Option<ItemState>,
    complete: bool,
    historical_paths: &Occupancy,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    // The key whose bytes this pass reads. It differs from the catalog path
    // only for a conflict copy: the remote source key stays occupied by the
    // local item while the Hub bytes are imported at the conflict path.
    let source = listed
        .and_then(|entry| OrdinaryPath::new(entry.key.clone()).ok())
        .unwrap_or_else(|| path.clone());
    // A pending transition is authoritative for this path: resume it, settle
    // it, or suppress re-import of an unchanged old name awaiting removal.
    if let Some(work) = &work
        && let Some(pending) = work.record.pending.clone()
    {
        return step_pending(
            ctx,
            &source,
            path,
            listed,
            work,
            &pending,
            committed,
            complete,
            historical_paths,
            paths,
            overlay,
        )
        .await;
    }

    match listed {
        Some(entry) => {
            step_present(
                ctx,
                &source,
                path,
                entry,
                work,
                committed,
                historical_paths,
                paths,
                overlay,
            )
            .await
        }
        None => {
            if !complete {
                // A gap in an incomplete listing never deletes anything.
                overlay.drift += 1;
                return Ok(());
            }
            match ctx.remote.observe_ordinary(path, ctx.cancel).await? {
                Some(object) => {
                    // The listing missed the key; the direct observation is
                    // what counts.
                    step_present(
                        ctx,
                        &source,
                        path,
                        &synthetic_entry(path, object.size),
                        work,
                        committed,
                        historical_paths,
                        paths,
                        overlay,
                    )
                    .await
                }
                None => step_absent(ctx, path, work, committed, paths, overlay).await,
            }
        }
    }
}

/// One listing entry reconstructed from a direct observation (the listing
/// missed the key). The stamp is unknown, so the cheap filter never applies
/// to it.
fn synthetic_entry(path: &OrdinaryPath, size: u64) -> OrdinaryEntry {
    OrdinaryEntry {
        key: path.as_str().to_owned(),
        size,
        is_file: true,
        modified: None,
        content_id: None,
    }
}

/// True when the agreement's latest settled item/version is exactly what the
/// catalog this round plans against carries at the path. A replacement guard
/// is authorized only by an agreement bound to the round's catalog: a record
/// that names another item or version — a peer committed and settled after
/// this round read its catalog — forces a refreshed round (refresh and
/// replan), never a write authorized by stale evidence.
fn agreement_binds_committed(agreed: &AgreedState, committed: Option<&ItemState>) -> bool {
    match agreed {
        AgreedState::Present(content) => committed.is_some_and(|state| {
            !state.deleted
                && state.kind == ItemKind::File
                && state.item_id == content.item_id
                && state.content_version_id == Some(content.version_id)
        }),
        AgreedState::Deleted(deletion) => match committed {
            None => true,
            Some(state) => state.deleted && state.item_id == deletion.item_id,
        },
    }
}

/// The committed proof that retires a Present agreement at a path with no
/// live catalog occupant: a historical agreement, or one still carrying a
/// pending removal (Delete, RenameCleanup) that this proof settles. A
/// tombstone at the old name does not hide a move: the same identity's live
/// destination is the move proof. With no destination, only a tombstone of
/// that exact identity is deletion proof. A pending content transition is
/// never retired by this proof — Adopt, Publish and Restore pendings stay
/// authoritative — and a live occupant at the path hides nothing into a
/// deletion.
pub(crate) fn historical_agreement_deletion(
    path: &OrdinaryPath,
    work: &AgreementWork,
    committed: Option<&ItemState>,
    paths: &Occupancy,
) -> Option<AgreedDeletion> {
    if committed.is_some_and(|state| !state.deleted) {
        return None;
    }
    if work.record.pending.as_ref().is_some_and(|pending| {
        !matches!(
            pending.kind,
            TransitionKind::Delete | TransitionKind::RenameCleanup
        )
    }) {
        return None;
    }
    let AgreedState::Present(content) = &work.record.agreed else {
        return None;
    };
    if let Some((_, destination)) = paths
        .live_location(content.item_id)
        .filter(|(destination, state)| *destination != path && state.kind == ItemKind::File)
    {
        return Some(AgreedDeletion {
            item_id: content.item_id,
            revision: destination.location_operation,
        });
    }
    let deleted = paths
        .deleted_at(path, content.item_id)
        .filter(|state| state.kind == ItemKind::File)?;
    Some(AgreedDeletion {
        item_id: content.item_id,
        revision: deleted.deletion_operation.unwrap_or(deleted.item_revision),
    })
}

/// One read-only pass's proof that the exact ordinary key is absent: the
/// complete inventory walked every key without listing it, or one direct
/// native observation of the exact key found it gone. A gap in an incomplete
/// listing is never absence, and an observation failure proves nothing.
async fn read_only_absence_proved<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    complete: bool,
) -> bool {
    if complete {
        return true;
    }
    matches!(
        ctx.remote.observe_ordinary_native(path, ctx.cancel).await,
        Ok(None)
    )
}

/// Settles one read-only device's removal agreement locally — no remote write
/// at all — when both exact proofs are in: the ordinary key is observed absent
/// and the committed catalog carries that exact item's tombstone, or the exact
/// identity's live move destination. This is how a connection that may not CAS
/// the shared record converges after another device committed the removal and
/// stopped before agreement settlement: the shared record's old pending record
/// stays untouched while the local mirror holds the settlement against its
/// unchanged strong validator (see [`ordinary_agreement::load`]). Returns the
/// settled work, or `None` while any proof is missing — a gap in an incomplete
/// listing, an unproven absence or an unproven identity keeps the transition
/// pending and never claims it current.
async fn settle_read_only_removal<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: Option<&AgreementWork>,
    paths: &Occupancy,
    complete: bool,
) -> Result<Option<AgreementWork>, OrdinaryError> {
    let Some(work) = work else {
        return Ok(None);
    };
    let Some(proof) = historical_agreement_deletion(path, work, paths.get(path), paths) else {
        return Ok(None);
    };
    if !read_only_absence_proved(ctx, path, complete).await {
        return Ok(None);
    }
    // A pending removal settles under its own durable operation identity —
    // exactly the record the writable CAS settlement installs. A historical
    // Present agreement settles under the committed proof's operation.
    let deletion = match work.record.pending.as_ref() {
        Some(pending) => AgreedDeletion {
            item_id: proof.item_id,
            revision: pending.operation_id,
        },
        None => proof,
    };
    match ordinary_agreement::settle_deleted_local(
        ctx.state,
        ctx.connection,
        &ctx.binding,
        path,
        work,
        &deletion,
    )
    .await
    {
        // A concurrent local writer advanced the mirror underneath this
        // settlement: it settles nothing this round and is re-proven next.
        Err(OrdinaryError::Stale) => Ok(None),
        result => result.map(Some),
    }
}

/// Settles one proved deletion at a path: a writable connection installs the
/// settled record in the shared agreement by CAS, a read-only one settles its
/// own mirror alone — never a remote write. Both install the exact same
/// settled record under the same durable identities, so a later settlement by
/// the other kind of connection meets it byte for byte.
async fn settle_proved_deletion<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    deletion: &AgreedDeletion,
) -> Result<AgreementWork, OrdinaryError> {
    if ctx.writable {
        ordinary_agreement::settle_deleted(
            &ordinary_agreement::AgreementContext::new(
                ctx.state,
                ctx.remote,
                ctx.connection,
                ctx.cancel,
            ),
            &ctx.binding,
            path,
            work,
            deletion,
        )
        .await
    } else {
        ordinary_agreement::settle_deleted_local(
            ctx.state,
            ctx.connection,
            &ctx.binding,
            path,
            work,
            deletion,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn step_present<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    source: &OrdinaryPath,
    path: &OrdinaryPath,
    entry: &OrdinaryEntry,
    work: Option<AgreementWork>,
    committed: Option<ItemState>,
    historical_paths: &Occupancy,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let mut work = work;
    // A source observed absent while its rename or deletion committed may be
    // recreated before the next collection. The committed move/deletion itself
    // retires the old path agreement, even when a historical tombstone is the
    // only occupant at that path; do not require another absent scan (which
    // the recreation would otherwise make impossible) before importing it.
    let historical_deletion = work.as_ref().and_then(|work| {
        historical_agreement_deletion(path, work, committed.as_ref(), historical_paths)
    });
    if let Some(deletion) = historical_deletion {
        let current = work.as_ref().ok_or(OrdinaryError::Format)?;
        let retired = match &current.record.agreed {
            AgreedState::Present(content) => Some(content.clone()),
            AgreedState::Deleted(_) => None,
        };
        // Settlement retires the durable digest, so it needs the same proof a
        // removal request needs: verified **replacement** bytes (a size
        // disagreement already proves different content) or verified absence
        // (settled by the absent pass). An unchanged old name still holding
        // exactly the retired agreement's bytes is merely awaiting its manual
        // removal after the committed move owns those bytes at their new name:
        // its durable agreement keeps that digest for every later pass and
        // every other device — never settled to Deleted, never re-imported.
        // The verified source evidence is retained with the obligation: the
        // digest-proving GET's exact bytes and validator, so a later writable
        // pass recognizes the unchanged old name instead of importing it as
        // changed content.
        let unchanged = match &retired {
            Some(content) if entry.size == content.size => {
                match verify_destination(ctx, path, content.size, &content.sha256).await? {
                    DestinationCheck::Matched(object) => Some((object, content.clone())),
                    DestinationCheck::Different(_) | DestinationCheck::Absent => None,
                }
            }
            _ => None,
        };
        if let Some((proved, content)) = unchanged {
            // The old name still holds exactly the retired bytes: persist the
            // cleanup obligation now. The rename's source was observed absent
            // before its instruction could install, and without this durable
            // obligation the historical presence evidence would read as a
            // current location claim — a later same-byte recreation would
            // move the item back and undo the committed rename.
            let destination = historical_paths
                .live_location(deletion.item_id)
                .filter(|(destination, _)| *destination != path)
                .map(|(destination, state)| (destination.clone(), state.clone()));
            // The removal instruction names the new name as the safe copy: it
            // is exposed only while that destination provably still carries
            // the moved content. A vanished (or changed) destination must
            // never have the user remove what may be their only copy. The
            // intended destination content is recorded with the obligation,
            // so every later pass verifies against exactly these bytes, never
            // against whatever a replacement leaves there.
            let destination_expected = match &destination {
                Some((_, state)) => match (state.content_size, state.content_sha256) {
                    (Some(size), Some(sha256)) if !state.deleted => Some((size, sha256)),
                    _ => None,
                },
                None => None,
            };
            let destination_safe = match (&destination, destination_expected) {
                (Some((destination, _)), Some((size, sha256))) => matches!(
                    verify_destination(ctx, destination, size, &sha256).await?,
                    DestinationCheck::Matched(_)
                ),
                (Some(_), None) => false,
                (None, _) => true,
            };
            let (kind, desired, action) = match &destination {
                Some((destination, _)) => (
                    TransitionKind::RenameCleanup,
                    DesiredState::RenameCleanup {
                        destination: destination.clone(),
                    },
                    MANUAL_REMOVE_OLD_NAME,
                ),
                _ => (
                    TransitionKind::Delete,
                    DesiredState::Deleted,
                    MANUAL_DELETE_PATH,
                ),
            };
            ordinary_agreement::record_pending(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                path,
                Some(current),
                deletion.item_id,
                kind,
                desired,
                TransitionEvidence {
                    // The intended destination content is durable cleanup
                    // evidence: later passes verify the removal instruction
                    // against exactly these bytes, never against whatever a
                    // replacement left at the destination.
                    candidate: destination_expected.map(|(size, sha256)| CandidateEvidence {
                        upload_id: None,
                        size,
                        sha256,
                    }),
                    destination: Some(ordinary_agreement::destination(&proved, content.sha256)),
                },
                destination_safe.then(|| action.to_owned()),
                None,
                Some(deletion.revision),
                ctx.cancel,
            )
            .await?;
            overlay.guards.insert(
                path.clone(),
                Some(ordinary_agreement::destination(&proved, content.sha256)),
            );
            overlay.drift += 1;
            return Ok(());
        }
        match settle_proved_deletion(ctx, path, current, &deletion).await {
            Ok(settled) => work = Some(settled),
            Err(OrdinaryError::Stale) => {
                overlay.drift += 1;
                return Ok(());
            }
            Err(error) => return Err(error),
        }
    }
    let listed_size = entry.size;
    let agreed = work.as_ref().and_then(|work| match &work.record.agreed {
        AgreedState::Present(content) => Some(content.clone()),
        AgreedState::Deleted(_) => None,
    });
    if let Some(agreed) = &agreed
        && agreed.size == listed_size
    {
        // A replacement guard is authorized only by an agreement whose latest
        // item/version the committed view of this round carries at this path:
        // a record a peer advanced after the round read its catalog forces a
        // refreshed round, never a guard captured against stale evidence.
        if !agreement_binds_committed(
            &work
                .as_ref()
                .expect("an agreed state has a record")
                .record
                .agreed,
            committed.as_ref(),
        ) {
            overlay.replan.insert(path.clone());
            overlay.drift += 1;
            return Ok(());
        }
        // Cheap unchanged filter: same size and the same modification stamp
        // this device last agreed. Unchanged existing ordinary objects keep
        // their exact key, bytes and validators — no move, no re-stage, no
        // PUT. A missing or moved stamp falls through to one direct
        // observation.
        let staging = work.as_ref().and_then(|work| work.staging.as_ref());
        let cheap_stamp = staging
            .filter(|staging| staging.modified.is_some())
            .is_some_and(|staging| staging.modified.as_deref() == entry.modified.as_deref());
        let cheap = cheap_stamp
            && matches!(
                native_identity(ctx, entry, agreed).await,
                None | Some(NativeIdentity::Match)
            );
        if cheap {
            // The listing stamp matches the last agreed proof: the agreed
            // validator is the destination guard captured for planning.
            overlay
                .guards
                .insert(path.clone(), Some(agreed_destination(agreed)));
            return Ok(());
        }
        let observed = match ctx.remote.observe_ordinary(path, ctx.cancel).await {
            Ok(observed) => observed,
            Err(failure) => {
                let error = OrdinaryError::from(failure);
                if unavailable(&error) {
                    // The supplemental transport cannot read the object: the
                    // native read-only content identity (or the recorded digest
                    // evidence) decides whether the key still holds the agreed
                    // bytes. A same-size change carries a different identity and
                    // is never mistaken for unchanged; nothing is written.
                    return if settled_by_identity(ctx, entry, agreed, staging).await {
                        overlay
                            .guards
                            .insert(path.clone(), Some(agreed_destination(agreed)));
                        Ok(())
                    } else {
                        overlay.drift += 1;
                        Ok(())
                    };
                }
                // Every other failure keeps its exact classification — a
                // path-scoped 404 among them — and is never weakened into an
                // identity verdict.
                return Err(error);
            }
        };
        match observed {
            Some(object) if object.validator == agreed.validator && object.size == agreed.size => {
                // Unchanged content confirmed against the agreed validator:
                // remember the stamp this proof relied on so later passes are
                // cheap, and touch nothing remotely.
                overlay.guards.insert(
                    path.clone(),
                    Some(ordinary_agreement::destination(&object, agreed.sha256)),
                );
                if let Some((work, staging)) = work.as_ref().zip(staging) {
                    let mut staging = staging.clone();
                    staging.modified = entry.modified.clone().or(staging.modified.clone());
                    ordinary_agreement::record_staging(
                        ctx.state,
                        ctx.connection,
                        path,
                        work,
                        &staging,
                    )
                    .await?;
                }
                return Ok(());
            }
            Some(_) => {}
            None => {
                // The key vanished between listing and observation. One
                // absence is never a deletion; leave it for the next pass.
                overlay.drift += 1;
                return Ok(());
            }
        }
    }

    // A changed, re-created or brand-new ordinary object: import its verified
    // bytes and overlay the delta on the committed catalog. The pending
    // transition (with its durable operation identity) is recorded before the
    // retain upload.
    import_ordinary(
        ctx,
        source,
        path,
        Some(entry),
        work,
        committed,
        paths,
        overlay,
    )
    .await
}

/// The destination evidence of an agreed object: the exact bytes and the
/// strong validator they were last verified with.
fn agreed_destination(agreed: &AgreedContent) -> DestinationEvidence {
    DestinationEvidence {
        size: agreed.size,
        sha256: agreed.sha256,
        validator: agreed.validator.clone(),
    }
}

/// The direct observation of one key when the listing has no entry for it.
/// `None` means a second absence check.
#[allow(clippy::too_many_arguments)]
async fn step_absent<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: Option<AgreementWork>,
    committed: Option<ItemState>,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    // Absence handling is restricted to files: catalog-only directories are
    // implicit structure on the Hub (they have no ordinary key) and are never
    // tombstoned by an absent listing entry.
    let live = committed
        .as_ref()
        .filter(|state| !state.deleted && state.kind == ItemKind::File)
        .cloned();
    let Some(state) = live else {
        if let Some(work) = work.as_ref()
            && work.record.pending.is_none()
            && let Some(staging) = work
                .staging
                .as_ref()
                .filter(|staging| staging.pre_cas_journal && staging.snapshot_id.is_some())
        {
            // The source vanished before a pre-CAS adoption could reopen.
            // This proves nothing about catalog deletion, but its staged take
            // is obsolete and must not consume the budget needed by other
            // ordinary files. Keep the journal while dropping only its source.
            let mut staging = staging.clone();
            staging.snapshot_id = None;
            staging.object = None;
            ordinary_agreement::record_staging(ctx.state, ctx.connection, path, work, &staging)
                .await?;
        }
        // Cleanup can lose its source observation race before installing a
        // pending record. Once the move or deletion is committed, its exact
        // catalog proof retires the historical Present agreement directly;
        // no additional absent scan is required.
        if let Some(work) = work.as_ref()
            && let Some(deletion) =
                historical_agreement_deletion(path, work, committed.as_ref(), paths)
        {
            overlay.guards.insert(path.clone(), None);
            match settle_proved_deletion(ctx, path, work, &deletion).await {
                Ok(_) => {}
                Err(OrdinaryError::Stale) => overlay.drift += 1,
                Err(error) => return Err(error),
            }
        }
        // Otherwise an agreed-deleted path is already settled and a missing
        // record is never a deletion. Guard collection is file-scoped, so a
        // non-file candidate leaves no guard entry behind.
        return Ok(());
    };
    // The key was directly observed absent: that expected absence is the
    // destination guard captured for planning.
    overlay.guards.insert(path.clone(), None);
    record_hub_removal(ctx, path, work.as_ref(), &state, paths, overlay).await
}

/// Reconciles one directly observed Hub-side removal of a live catalog file:
/// the pending `Delete` transition (with its durable operation identity)
/// precedes the overlay tombstone the plan will commit, and settlement still
/// waits for a later direct observation plus the committed catalog. This is
/// also how a removal that arrives **after** a `HEAD` commit carrying the
/// file's bytes is reconciled — never by drifting forever.
async fn record_hub_removal<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: Option<&AgreementWork>,
    state: &ItemState,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let desired = DesiredState::Deleted;
    let operation =
        ordinary_agreement::transition_operation(work, TransitionKind::Delete, &desired);
    ordinary_agreement::record_pending(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        work,
        state.item_id,
        TransitionKind::Delete,
        desired,
        TransitionEvidence {
            candidate: None,
            destination: None,
        },
        None,
        None,
        // The tombstone and its record share one durable operation identity.
        Some(operation),
        ctx.cancel,
    )
    .await?;
    emit_tombstone(path, state, operation, paths, overlay);
    Ok(())
}

/// Emits the exact tombstone of one ordinary file under the transition's
/// durable operation identity. Parents are never touched: a catalog-only
/// empty directory survives the disappearance of its last ordinary child.
fn emit_tombstone(
    path: &OrdinaryPath,
    state: &ItemState,
    operation: OperationId,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) {
    let old_revision = state.item_revision;
    let tombstone = ItemRecord {
        item_id: state.item_id,
        parent_id: state.parent_id,
        name: state.name.clone(),
        kind: state.kind,
        item_revision: operation,
        content_version_id: state.content_version_id,
        deleted: true,
        content_operation: state.content_operation,
        location_operation: state.location_operation,
        deletion_operation: Some(operation),
    };
    let state = ItemState::from_record(&tombstone, state.content_sha256, state.content_size)
        .expect("a tombstone of a valid item is valid");
    paths.insert(path.clone(), state);
    overlay.ops.push(RemoteOp {
        record: tombstone,
        change: ChangeKind::Deletion,
        old_revision: Some(old_revision),
    });
}

/// Releases a materialized PUT source whose guarded write was superseded by
/// the ordinary winner now being imported. The immutable object, operation,
/// version and validator evidence stay bound to the pending transition until
/// the winner's own CAS installs; only the redundant physical copy retires.
async fn release_superseded_put_source<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
) -> Result<AgreementWork, OrdinaryError> {
    let Some(pending) = work.record.pending.as_ref().filter(|pending| {
        matches!(
            pending.kind,
            TransitionKind::Publish | TransitionKind::Restore
        )
    }) else {
        return Ok(work.clone());
    };
    let Some(staging) = work.staging.as_ref().filter(|staging| {
        staging.operation_id == *pending.operation_id.as_uuid() && staging.snapshot_id.is_some()
    }) else {
        return Ok(work.clone());
    };
    let mut released = staging.clone();
    released.snapshot_id = None;
    ordinary_agreement::record_staging(ctx.state, ctx.connection, path, work, &released).await
}

/// Imports one changed or new ordinary object: stream to durable staging,
/// hash while downloading, verify against a second direct observation, then
/// retain the verified bytes under `.hfdrive/objects/<upload-id>` through the
/// existing native checkpoints.
#[allow(clippy::too_many_arguments)]
async fn import_ordinary<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    source: &OrdinaryPath,
    path: &OrdinaryPath,
    entry: Option<&OrdinaryEntry>,
    mut work: Option<AgreementWork>,
    committed: Option<ItemState>,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    // A file/directory collision between this key and the working namespace
    // is quarantined from the mutation plan (surfaced by exact path) while
    // the rest of the pass keeps its ready work — nothing is downloaded,
    // staged or uploaded for a key that cannot join the namespace.
    if let Some(conflict) = file_directory_conflict(path, paths) {
        overlay.conflicts.push(conflict);
        overlay.drift += 1;
        return Ok(());
    }
    // Every winner-import route passes through here, including a matching
    // safe-elsewhere sibling and a resolved conflict side. Release the old
    // PUT copy before admission so a one-file budget never deadlocks.
    if let Some(current) = work.as_ref() {
        work = Some(release_superseded_put_source(ctx, path, current).await?);
    }
    // Staging is reused only for the *same* pending adoption whose recorded
    // candidate still describes the listed object and whose durable staging
    // is bound to that exact pending operation, or for its pre-CAS local
    // journal after revalidation. Any other transition kind, operation
    // identity or changed content clears the old snapshot/object evidence and
    // mints fresh upload and version identities (the operation identity is
    // decided by the same content rule when the pending record is written).
    let resume = match (&work, entry) {
        (Some(work), Some(entry)) => {
            let pending = work
                .record
                .pending
                .as_ref()
                .filter(|pending| pending.kind == TransitionKind::Adopt);
            let staging = work.staging.as_ref();
            let candidate = pending.and_then(|pending| pending.evidence.candidate.as_ref());
            match (pending, staging, candidate) {
                (Some(pending), Some(staging), Some(candidate))
                    if staging.operation_id == *pending.operation_id.as_uuid()
                        && candidate.size == entry.size
                        && candidate.upload_id == UploadId::from_uuid(staging.upload_id).ok() =>
                {
                    Some((
                        pending.operation_id,
                        staging.clone(),
                        Some(candidate.clone()),
                    ))
                }
                // The local journal intentionally has no shared pending
                // transition before its first CAS. Its ready snapshot is
                // still operation-bound evidence: revalidate and reuse it
                // rather than admitting a second download under a full
                // one-file staging budget.
                (None, Some(staging), None)
                    if staging.pre_cas_journal
                        && staging.snapshot_id.is_some()
                        && (work.record.pending.is_none()
                            || work.record.pending.as_ref().is_some_and(|pending| {
                                pending.operation_id.as_uuid() != &staging.operation_id
                            })) =>
                {
                    OperationId::from_uuid(staging.operation_id)
                        .ok()
                        .map(|operation| (operation, staging.clone(), None))
                }
                _ => None,
            }
        }
        _ => None,
    };
    // When the previous operation retained its primary binding, the proposed
    // winner is the secondary pre-CAS binding. Reuse and revalidate that exact
    // take rather than admitting a second snapshot under a one-file budget.
    let resume = match (
        resume,
        work.as_ref().and_then(|work| {
            work.staging
                .as_ref()
                .and_then(|staging| staging.pre_cas_replacement.as_deref())
                .filter(|staging| staging.pre_cas_journal && staging.snapshot_id.is_some())
        }),
    ) {
        (None, Some(staging)) => OperationId::from_uuid(staging.operation_id)
            .ok()
            .map(|operation| (operation, staging.clone(), None)),
        (resume, _) => resume,
    };
    if resume.is_none() {
        let cleared = work.as_ref().and_then(|work| {
            let adoption = work
                .record
                .pending
                .as_ref()
                .is_some_and(|pending| pending.kind == TransitionKind::Adopt)
                || (work.record.pending.is_none()
                    && work
                        .staging
                        .as_ref()
                        .is_some_and(|staging| staging.pre_cas_journal));
            let staging = work
                .staging
                .as_ref()
                .filter(|staging| adoption && staging.snapshot_id.is_some())?;
            let mut cleared = staging.clone();
            cleared.snapshot_id = None;
            cleared.object = None;
            Some(cleared)
        });
        if let Some(cleared) = cleared {
            // A listed size change (or another superseding observation) makes
            // the old adoption take unusable. Persist its retirement before
            // admitting the replacement so its bytes cannot exhaust a
            // one-file budget. Other transition kinds keep their recovery
            // source until their own superseding record is installed.
            let current = work.as_ref().ok_or(OrdinaryError::Format)?;
            let updated = ordinary_agreement::record_staging(
                ctx.state,
                ctx.connection,
                path,
                current,
                &cleared,
            )
            .await?;
            work = Some(updated);
        }
    }
    let (mut upload_id, mut version_id, mut staging) = match &resume {
        Some((_, staging, _)) => (
            UploadId::from_uuid(staging.upload_id).expect("a UUID is never nil"),
            VersionId::from_uuid(staging.version_id).expect("a UUID is never nil"),
            staging.clone(),
        ),
        None => {
            let upload_id = UploadId::new();
            let version_id = VersionId::new();
            // The operation id is stamped by the pending record write below.
            (
                upload_id,
                version_id,
                ordinary_agreement::staging(OperationId::new(), upload_id, version_id),
            )
        }
    };

    // 1. Stream bounded chunks to durable staging, hashing as they land,
    //    then verify against a second direct observation. Every staged
    //    snapshot this call created and the verification abandons — an edit
    //    between the download and the verification GETs, a repeated change
    //    under the pass, or an error exit — retires immediately: no staged
    //    bytes are ever orphaned by a verification that will never use them.
    let reused_snapshot = resume
        .as_ref()
        .and_then(|(_, staging, _)| staging.snapshot_id);
    let redirected = source != path;
    let mut verified = match stage_one_take(ctx, source, &mut staging).await {
        Ok(verified) => verified,
        Err(error) => {
            if let Some(snapshot_id) = reused_snapshot
                && matches!(
                    &error,
                    OrdinaryError::Remote(RemoteError::RemoteContentUnavailable)
                )
            {
                // A pre-CAS source can disappear before its staged take is
                // reopened. The operation-bound snapshot is then obsolete;
                // release it even though no replacement download can start.
                ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id)
                    .await;
            }
            return Err(error);
        }
    };
    if verified.is_none() {
        // The staged bytes no longer describe the key (a same-size edit or a
        // vanished object under the first pass): clear the old snapshot and
        // object evidence and re-stage the current bytes under fresh upload
        // and version identities. Release a reused snapshot before the second
        // admission so its own bytes cannot deadlock a one-file budget.
        if let Some(snapshot_id) = reused_snapshot {
            ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id)
                .await;
        }
        upload_id = UploadId::new();
        version_id = VersionId::new();
        staging = ordinary_agreement::staging(OperationId::new(), upload_id, version_id);
        verified = stage_one_take(ctx, source, &mut staging).await?;
    }
    let Some((mut snapshot, observed)) = verified else {
        // The object keeps changing under the import: leave it for the next
        // pass. Nothing is deleted and nothing is uploaded.
        overlay.drift += 1;
        return Ok(());
    };
    let content_changed = matches!(
        &resume,
        Some((_, _, Some(candidate)))
            if snapshot.size != candidate.size || snapshot.sha256 != candidate.sha256
    );
    if content_changed {
        // These bytes are verified current but no longer match the resumed
        // transition's recorded candidate: the content changed, so the upload
        // and version identities are fresh (the staged file itself is the
        // verified current content and is kept).
        upload_id = UploadId::new();
        version_id = VersionId::new();
        snapshot.upload_id = upload_id;
    }
    staging.upload_id = *upload_id.as_uuid();
    staging.version_id = *version_id.as_uuid();
    staging.modified = entry.and_then(|entry| entry.modified.clone());
    staging.validator = Some(observed.validator.clone());
    if redirected {
        staging.source_validator = Some(observed.validator.clone());
        staging.source_size = Some(snapshot.size);
        staging.source_sha256 = Some(snapshot.sha256);
    }

    // The exact catalog identities and the canonical display timestamp of
    // this transition's catalog mutation are decided and persisted **before**
    // the transition's effects: an interrupted replay — a recreated name
    // included — re-emits the very same records and the byte-identical
    // immutable version, and never mints a second identity or timestamp. A
    // content change under the transition recomputes the display stamp.
    let item_id = resolved_item_id(
        ctx.workspace,
        path,
        committed.as_ref(),
        paths,
        &ctx.local_paths,
        staging.item_id,
    );
    staging.item_id = Some(*item_id.as_uuid());
    // The item's pre-mutation location is frozen with the transition: a
    // resumed replay keeps the location the original dispatch saw, so a
    // peer's committed move in between is detectable (and preserved).
    if staging.prior_path.is_none() {
        staging.prior_path = paths
            .live_location(item_id)
            .map(|(location, _)| location.as_str().to_owned());
    }
    let planned_parents = parent_plan(
        ctx.workspace,
        path,
        paths,
        &ctx.local_paths,
        &staging.parent_ids,
    );
    staging.parent_ids = planned_parents
        .iter()
        .map(|(_, id)| *id.as_uuid())
        .collect();
    let display_at = match (&resume, content_changed) {
        (Some(_), false) => staging
            .display_time
            .clone()
            .filter(|value| is_canonical_timestamp(value)),
        _ => None,
    }
    .unwrap_or_else(|| display_time(entry.and_then(|entry| entry.modified.as_ref())));
    staging.display_time = Some(display_at.clone());
    staging
        .display_name
        .get_or_insert_with(|| path.name().to_owned());
    // The verified bytes are exactly this device's own dispatched key write:
    // while its publication is unresolved the write stays bound to that
    // operation's resolution — never imported as a peer edit (which would mint
    // a fresh catalog identity over the settled HEAD) and never re-emitted as
    // a catalog mutation. A resolved write's superseded bytes are repaired by
    // the pending-transition path, not adopted here. Different bytes are a
    // genuine peer edit and import normally. The take this call staged can
    // never join a transition now: release it unless the recovery journal
    // already owns it, so no staged bytes are orphaned.
    if let Some(current) = work.as_ref()
        && own_dispatched_write(ctx, current, snapshot.size, &snapshot.sha256)
            .await?
            .is_some()
    {
        if let Some(snapshot_id) = staging.snapshot_id
            && !work.as_ref().is_some_and(|current| {
                current.staging.as_ref().is_some_and(|staging| {
                    staging.owns_snapshot(snapshot_id)
                        || staging
                            .pre_cas_replacement
                            .as_deref()
                            .is_some_and(|staging| staging.owns_snapshot(snapshot_id))
                })
            })
        {
            ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id)
                .await;
            staging.snapshot_id = None;
        }
        overlay.drift += 1;
        return Ok(());
    }
    // 2. Record the pending transition (durable operation identity, staged
    //    candidate) before any external retain effect. The installation binds
    //    to the agreement revision this decision was made against.
    let candidate = ordinary_agreement::candidate(snapshot.size, snapshot.sha256, upload_id);
    let work = match ordinary_agreement::record_pending(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        work.as_ref(),
        item_id,
        TransitionKind::Adopt,
        DesiredState::Content {
            size: snapshot.size,
            sha256: snapshot.sha256,
        },
        TransitionEvidence {
            candidate: Some(candidate),
            // A conflict copy writes a different key than it reads: the
            // source key's validator proves the bytes, while the conflict
            // key is an expected absence (or guarded below on replay).
            destination: (!redirected)
                .then(|| ordinary_agreement::destination(&observed, snapshot.sha256)),
        },
        None,
        Some(staging.clone()),
        match (&resume, content_changed) {
            (Some((operation, _, _)), false) => Some(*operation),
            _ => None,
        },
        ctx.cancel,
    )
    .await
    {
        Ok(work) => work,
        Err(error) => {
            // A pre-CAS journal deliberately owns both the previous operation
            // and this proposed winner until the CAS outcome is known. Retire
            // the ready snapshot only when no durable local binding owns it
            // (most importantly, when a peer won and replaced that journal).
            let snapshot_owned = if let Some(snapshot_id) = staging.snapshot_id {
                ctx.state
                    .path_agreement(ctx.connection, path.clone())
                    .await?
                    .map(|row| ordinary_agreement::decode_work(&row))
                    .transpose()?
                    .and_then(|work| work.staging)
                    .is_some_and(|current| current.owns_snapshot(snapshot_id))
            } else {
                false
            };
            if !snapshot_owned && let Some(snapshot_id) = staging.snapshot_id {
                ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id)
                    .await;
            }
            return Err(error);
        }
    };
    let operation = work
        .record
        .pending
        .as_ref()
        .map(|pending| pending.operation_id)
        .ok_or(OrdinaryError::Format)?;
    // The staged work is bound to the recorded transition's durable
    // operation identity: `record_pending` stamped its own copy, and the
    // staging evidence persisted below must name that same identity — never
    // the placeholder this evidence was minted with.
    staging.operation_id = *operation.as_uuid();
    // 3. Retain the verified bytes under .hfdrive/objects/<upload-id>. An
    //    already-retained object is reused only when it is bound to this
    //    exact upload identity and these exact bytes — never a stale staged
    //    object from an earlier identity.
    let object = match staging.object.clone().filter(|object| {
        object.key.upload_id() == upload_id
            && object.size == snapshot.size
            && object.sha256 == snapshot.sha256
    }) {
        Some(object) => object,
        None => {
            let object = retain(ctx, &snapshot, operation).await?;
            let mut staging = staging.clone();
            staging.object = Some(object.clone());
            ordinary_agreement::record_staging(ctx.state, ctx.connection, path, &work, &staging)
                .await?;
            object
        }
    };

    // 4. Overlay the verified delta on the committed catalog: every created
    //    or revived parent directory is emitted **before** the file operation
    //    so the plan applies a valid namespace in order.
    let emitted_depths = emitted_parent_depths(path, paths);
    let old_revision = paths.get(path).map(|state| state.item_revision);
    // The record builder reads the namespace as it may reuse it: a freed name
    // (a tombstone that cannot hold the kind one record needs) is absent to
    // it, so the parent chain carries the planned fresh live directory
    // identity instead of a dead one.
    let mut builder = paths.merged();
    drop_freed_names(path, &mut builder);
    let (mut record, parents) = ordinary_file_record(
        ctx.workspace,
        ctx.root_item,
        path,
        version_id,
        operation,
        &mut builder,
    )?;
    // The catalog identity was decided (and anchored in the pending record)
    // before the transition; the record carries exactly that identity.
    record.item_id = item_id;
    emit_parents(
        path,
        &mut record,
        parents,
        &emitted_depths,
        &planned_parents,
        paths,
        overlay,
    )?;
    let display = DisplayMetadata {
        name: path.name().to_owned(),
        modified_at: display_at,
    };
    let state = ItemState::from_record(&record, Some(object.sha256), Some(object.size))
        .map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))?;
    paths.insert(path.clone(), state);
    overlay.ops.push(RemoteOp {
        record,
        change: ChangeKind::Create,
        old_revision,
    });
    overlay.versions.push(PlannedVersion {
        version_id,
        object,
        display,
    });
    if !redirected {
        overlay
            .adopted
            .insert(path.clone(), (snapshot.size, snapshot.sha256));
    }
    // The verified observation is this pass's destination guard for the path.
    // A conflict copy reads the source key but writes the conflict key, whose
    // expected state is absence; `publish_ordinary` creates it under the
    // create guard rather than the source key's validator.
    overlay.guards.insert(
        path.clone(),
        (!redirected).then(|| ordinary_agreement::destination(&observed, snapshot.sha256)),
    );
    if redirected {
        // The conflict copy now owns the source key's bytes. The local
        // create at the source path may replace that key under the exact
        // source validator, never under a create guard that would lose a
        // race against the peer object.
        overlay.guards.insert(
            source.clone(),
            Some(ordinary_agreement::destination(&observed, snapshot.sha256)),
        );
    }
    Ok(())
}

/// One download-and-verify take of one ordinary import. A staged snapshot
/// this take created and then abandoned — the verification saw different
/// bytes, an edit landed between the download and the verification GETs, or
/// the verification errored out — retires immediately (its staged bytes are
/// physically released). A snapshot durable evidence already named is left to
/// the evidence trail that owns it. `Ok(None)` means the take did not prove
/// the key's current bytes.
async fn stage_one_take<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    staging: &mut StagingEvidence,
) -> Result<Option<(StableSnapshot, OrdinaryObject)>, OrdinaryError> {
    let prior = staging.snapshot_id;
    let snapshot = stage_download(ctx, path, staging).await?;
    let created = staging.snapshot_id != prior;
    let verified = verify_destination(ctx, path, snapshot.size, &snapshot.sha256).await;
    let matched = match verified {
        Ok(DestinationCheck::Matched(object)) => Some(object),
        Ok(DestinationCheck::Different(_) | DestinationCheck::Absent) => None,
        Err(error) => {
            retire_created_snapshot(ctx, created, &snapshot).await;
            return Err(error);
        }
    };
    let Some(object) = matched else {
        retire_created_snapshot(ctx, created, &snapshot).await;
        return Ok(None);
    };
    Ok(Some((snapshot, object)))
}

/// Retires one staged snapshot this import created and abandoned. Retirement
/// is bookkeeping cleanup: its own failure never masks the import's outcome.
async fn retire_created_snapshot<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    created: bool,
    snapshot: &StableSnapshot,
) {
    if created {
        ordinary_agreement::retire_staged_snapshot(
            ctx.state,
            ctx.connection,
            *snapshot.snapshot_id.as_uuid(),
        )
        .await;
    }
}

/// Drops the freed names one record build must not see: a tombstone that
/// cannot hold the kind needed at a path reserves that name no longer, so the
/// builder creates the missing parent (or file) with a fresh live identity.
fn drop_freed_names(path: &OrdinaryPath, builder: &mut BTreeMap<OrdinaryPath, ItemState>) {
    let depth = path.as_str().matches('/').count() + 1;
    for d in 1..depth {
        let Some(prefix) = path_prefix(path, d) else {
            continue;
        };
        if builder
            .get(&prefix)
            .is_some_and(|state| state.deleted && state.kind != ItemKind::Directory)
        {
            builder.remove(&prefix);
        }
    }
    if builder
        .get(path)
        .is_some_and(|state| state.deleted && state.kind != ItemKind::File)
    {
        builder.remove(path);
    }
}

/// The first `components` components of one exact ordinary path.
fn path_prefix(path: &OrdinaryPath, components: usize) -> Option<OrdinaryPath> {
    let parts: Vec<&str> = path.as_str().split('/').collect();
    if components == 0 || components >= parts.len() {
        return None;
    }
    OrdinaryPath::new(parts[..components].join("/")).ok()
}

/// The durable catalog identity one ordinary path carries: the exact identity
/// this transition's durable evidence already fixed (an interrupted replay
/// never mints a second one), then its existing catalog identity (live or
/// tombstoned at this exact path, when the occupant can hold a file), then
/// the deterministic ordinary identity — unless that derived identity is
/// already carried by a different path (a recreated old name after a rename)
/// or belongs to a tombstone of another kind at this very path (a freed name
/// the identity cannot follow), in which case a fresh identity is minted so
/// both paths, both identities and both digests survive.
fn resolved_item_id(
    workspace: hfdrive_core::ids::WorkspaceId,
    path: &OrdinaryPath,
    committed: Option<&ItemState>,
    paths: &Occupancy,
    local_paths: &BTreeMap<OrdinaryPath, ItemId>,
    evidence_id: Option<uuid::Uuid>,
) -> ItemId {
    if let Some(item_id) = evidence_id.and_then(|id| ItemId::from_uuid(id).ok()) {
        return item_id;
    }
    if let Some(state) = paths.live_at(path)
        && state.kind == ItemKind::File
    {
        return state.item_id;
    }
    if let Some(item_id) = local_paths.get(path) {
        return *item_id;
    }
    if let Some(state) = paths.get(path).or(committed)
        && state.kind == ItemKind::File
    {
        return state.item_id;
    }
    let derived = ordinary_item_id(workspace, path);
    let carried_by_other_kind = paths
        .get(path)
        .is_some_and(|state| state.item_id == derived && state.kind != ItemKind::File);
    if carried_by_other_kind || paths.carried_elsewhere(path, derived) {
        return ItemId::new();
    }
    derived
}

/// The exact catalog identities one import's emitted parent directories
/// carry, decided **before** the transition's effects (one entry per ancestor
/// depth, ascending) so an interrupted replay re-emits the very same records.
/// A missing parent carries its deterministic identity unless that identity
/// lives elsewhere; a tombstoned directory parent is revived under its own
/// identity; a freed name (its tombstone cannot hold a directory) becomes a
/// fresh live directory identity — a deleted file never reserves a directory
/// name forever.
fn parent_plan(
    workspace: hfdrive_core::ids::WorkspaceId,
    path: &OrdinaryPath,
    paths: &Occupancy,
    local_paths: &BTreeMap<OrdinaryPath, ItemId>,
    evidence_ids: &[uuid::Uuid],
) -> Vec<(usize, ItemId)> {
    let depth = path.as_str().matches('/').count() + 1;
    let mut plan = Vec::new();
    for (index, ancestor) in (1..depth).enumerate() {
        let Some(prefix) = path_prefix(path, ancestor) else {
            continue;
        };
        let identity = evidence_ids
            .get(index)
            .and_then(|id| ItemId::from_uuid(*id).ok())
            .unwrap_or_else(|| match paths.get(&prefix) {
                // A live or tombstoned directory keeps its own identity (a
                // tombstone is revived by the record builder).
                Some(state) if state.kind == ItemKind::Directory => state.item_id,
                // A freed name: the directory is a fresh live identity, never
                // the dead occupant's.
                Some(_) => ItemId::new(),
                None => local_paths.get(&prefix).copied().unwrap_or_else(|| {
                    let derived = ordinary_item_id(workspace, &prefix);
                    if paths.carried_elsewhere(&prefix, derived) {
                        ItemId::new()
                    } else {
                        derived
                    }
                }),
            });
        plan.push((ancestor, identity));
    }
    plan
}

/// The keys quarantined from the mutation plan: every surfaced conflict key
/// plus everything at or beneath a colliding directory component — the
/// component may be an explicit listed directory, an implicit one (a prefix of
/// any listed key) or one the committed catalog owns. They are surfaced by
/// exact path and never rewritten, while unrelated ready work proceeds.
fn quarantined_entries(tree: &OrdinaryTree, paths: &Occupancy) -> BTreeSet<OrdinaryPath> {
    let mut quarantined = BTreeSet::new();
    for conflict in &tree.conflicts {
        let Ok(key) = OrdinaryPath::new(conflict.key.clone()) else {
            continue;
        };
        match &conflict.kind {
            OrdinaryConflictKind::FileDirectory { .. } => {
                quarantine_component(&key, tree, paths, &mut quarantined);
                quarantined.insert(key);
            }
            OrdinaryConflictKind::CaseCollision { with } => {
                let prefix = format!("{}/", key.as_str());
                let is_directory_component = tree
                    .files
                    .keys()
                    .any(|path| path.as_str().starts_with(&prefix))
                    || tree.directories.contains(key.as_str())
                    || paths.keys().any(|path| path.as_str().starts_with(&prefix));
                if is_directory_component {
                    quarantine_component(&key, tree, paths, &mut quarantined);
                    if let Ok(other) = OrdinaryPath::new(with.clone()) {
                        quarantine_component(&other, tree, paths, &mut quarantined);
                    }
                } else {
                    // Preserve the existing leaf-collision behavior: one exact
                    // spelling remains usable while the other stays pending.
                    quarantined.insert(key);
                }
            }
            OrdinaryConflictKind::InvalidPath(_) => {
                quarantined.insert(key);
            }
        }
    }
    // One collision class the listing alone cannot see: a listed file whose
    // name is also a directory component of the tree around it — an implicit
    // directory of any listed key, or a committed directory (or committed
    // item's ancestry). The whole colliding component quarantines; unrelated
    // work is untouched.
    let mut directory_uses: BTreeSet<OrdinaryPath> = BTreeSet::new();
    let collect_ancestors = |key: &OrdinaryPath, uses: &mut BTreeSet<OrdinaryPath>| {
        let depth = key.as_str().matches('/').count() + 1;
        for d in 1..depth {
            if let Some(prefix) = path_prefix(key, d) {
                uses.insert(prefix);
            }
        }
    };
    for path in tree.files.keys() {
        collect_ancestors(path, &mut directory_uses);
    }
    for key in &tree.directories {
        if let Ok(path) = OrdinaryPath::new(key.clone()) {
            collect_ancestors(&path, &mut directory_uses);
            directory_uses.insert(path);
        }
    }
    for (path, state) in paths.iter() {
        if state.deleted {
            continue;
        }
        collect_ancestors(path, &mut directory_uses);
        if state.kind == ItemKind::Directory {
            directory_uses.insert(path.clone());
        }
    }
    for path in tree.files.keys() {
        if directory_uses.contains(path) {
            quarantine_component(path, tree, paths, &mut quarantined);
        }
    }
    quarantined
}

/// Quarantines one colliding component: the exact key and everything at or
/// beneath its directory prefix, listed or committed.
fn quarantine_component(
    key: &OrdinaryPath,
    tree: &OrdinaryTree,
    paths: &Occupancy,
    quarantined: &mut BTreeSet<OrdinaryPath>,
) {
    quarantined.insert(key.clone());
    let folded = hfdrive_core::names::collision_key(key.as_str());
    for path in tree.files.keys().chain(paths.keys()) {
        let candidate = hfdrive_core::names::collision_key(path.as_str());
        if candidate
            .strip_prefix(folded.as_slice())
            .is_some_and(|rest| rest.first() == Some(&b'/'))
        {
            quarantined.insert(path.clone());
        }
    }
}

/// True at a quarantined key or beneath a quarantined directory component.
/// Checking ancestors is essential for a new local file that was absent from
/// both the Hub inventory and the committed catalog during collection.
pub(crate) fn path_is_quarantined(
    path: &OrdinaryPath,
    quarantined: &BTreeSet<OrdinaryPath>,
) -> bool {
    if quarantined.contains(path) {
        return true;
    }
    let folded_path = hfdrive_core::names::collision_key(path.as_str());
    if quarantined
        .iter()
        .any(|blocked| hfdrive_core::names::collision_key(blocked.as_str()) == folded_path)
    {
        return true;
    }
    let depth = path.as_str().matches('/').count() + 1;
    (1..depth).any(|components| {
        path_prefix(path, components).is_some_and(|prefix| {
            let folded = hfdrive_core::names::collision_key(prefix.as_str());
            quarantined.contains(&prefix)
                || quarantined
                    .iter()
                    .any(|blocked| hfdrive_core::names::collision_key(blocked.as_str()) == folded)
        })
    })
}

/// The file/directory collision between one ordinary key and the working
/// namespace, surfaced by exact path — never rewritten. This mirrors the
/// record builder's rule exactly: every ancestor must be a directory and the
/// key itself must not be one. A **deleted** occupant never collides: its
/// name is freed once its removal settles (a deleted file never reserves a
/// directory name forever) and the record builder either revives it (same
/// kind) or creates a fresh live identity (other kind).
fn file_directory_conflict(path: &OrdinaryPath, paths: &Occupancy) -> Option<OrdinaryConflict> {
    let depth = path.as_str().matches('/').count() + 1;
    for d in 1..depth {
        let Some(prefix) = path_prefix(path, d) else {
            continue;
        };
        if let Some(state) = paths.get(&prefix)
            && !state.deleted
            && state.kind != ItemKind::Directory
        {
            return Some(OrdinaryConflict {
                key: prefix.as_str().to_owned(),
                kind: OrdinaryConflictKind::FileDirectory {
                    with: path.as_str().to_owned(),
                },
            });
        }
    }
    if let Some(state) = paths.get(path)
        && !state.deleted
        && state.kind != ItemKind::File
    {
        return Some(OrdinaryConflict {
            key: path.as_str().to_owned(),
            kind: OrdinaryConflictKind::FileDirectory {
                with: "the managed directory at this exact path".to_owned(),
            },
        });
    }
    None
}

/// The depths of the ancestors one ordinary import must emit before the file
/// itself: every missing parent (created) and every tombstoned parent
/// (revived), in ascending depth — exactly the records
/// [`ordinary_file_record`] builds, so each parent record pairs with its own
/// actual path.
fn emitted_parent_depths(path: &OrdinaryPath, paths: &Occupancy) -> Vec<usize> {
    let depth = path.as_str().matches('/').count() + 1;
    let mut emitted = Vec::new();
    for d in 1..depth {
        let Some(prefix) = path_prefix(path, d) else {
            continue;
        };
        match paths.get(&prefix) {
            None => emitted.push(d),
            Some(state) if state.deleted => emitted.push(d),
            Some(_) => {}
        }
    }
    emitted
}

/// Emits the created and revived parent directories of one ordinary file
/// before its own record, each at its actual path and under exactly the
/// identity the pre-effect plan fixed (a replay never mints a second one). A
/// revived tombstone keeps its identity; a freed name or an identity already
/// live at a different path carries a fresh one (rewritten through the
/// children's parent links), so both paths, both identities and both digests
/// survive.
#[allow(clippy::too_many_arguments)]
fn emit_parents(
    path: &OrdinaryPath,
    record: &mut ItemRecord,
    mut parents: Vec<ItemRecord>,
    emitted_depths: &[usize],
    planned: &[(usize, ItemId)],
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let mut rewritten: BTreeMap<ItemId, ItemId> = BTreeMap::new();
    for (parent, depth) in parents.iter_mut().zip(emitted_depths.iter().copied()) {
        if let Some(parent_id) = parent.parent_id {
            parent.parent_id = Some(rewritten.get(&parent_id).copied().unwrap_or(parent_id));
        }
        let Some((_, identity)) = planned
            .iter()
            .find(|(planned_depth, _)| *planned_depth == depth)
        else {
            return Err(OrdinaryError::Rejected(
                "ordinary parent identity was not planned".to_owned(),
            ));
        };
        if *identity != parent.item_id {
            rewritten.insert(parent.item_id, *identity);
            parent.item_id = *identity;
        }
    }
    if let Some(parent_id) = record.parent_id {
        record.parent_id = Some(rewritten.get(&parent_id).copied().unwrap_or(parent_id));
    }
    for (parent, depth) in parents.into_iter().zip(emitted_depths.iter().copied()) {
        let prefix = path_prefix(path, depth)
            .ok_or_else(|| OrdinaryError::Rejected("detached ordinary parent".to_owned()))?;
        let state = ItemState::from_record(&parent, None, None)
            .map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))?;
        paths.insert(prefix, state);
        overlay.ops.push(RemoteOp {
            record: parent,
            change: ChangeKind::Create,
            old_revision: None,
        });
    }
    Ok(())
}

/// Resumes, settles or suppresses one path with a recorded pending
/// transition.
#[allow(clippy::too_many_arguments)]
async fn step_pending<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    source: &OrdinaryPath,
    path: &OrdinaryPath,
    listed: Option<&OrdinaryEntry>,
    work: &AgreementWork,
    pending: &PendingTransition,
    committed: Option<ItemState>,
    complete: bool,
    historical_paths: &Occupancy,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let live = committed.as_ref().filter(|state| !state.deleted).cloned();
    match pending.kind {
        TransitionKind::Delete | TransitionKind::RenameCleanup => {
            // The cleanup cannot be guarded by the service: the ordinary
            // bytes stay untouched until a direct observation confirms the
            // user removed them.
            // The shared record is recovery evidence, not current proof that
            // removal is safe. Suppress this device's visible instruction
            // before an incomplete listing or the first fallible source
            // observation can leave the reproof unfinished; only exact source
            // and destination evidence below may restore it.
            ordinary_agreement::mirror_manual_action(ctx.state, ctx.connection, path, work, None)
                .await?;
            if listed.is_none() && !complete {
                overlay.drift += 1;
                return Ok(());
            }
            match ctx.remote.observe_ordinary(path, ctx.cancel).await? {
                None => {
                    // The directly observed absence is the destination guard
                    // captured for planning.
                    overlay.guards.insert(path.clone(), None);
                    match live.as_ref() {
                        // Confirmed absent while the committed catalog still
                        // carries the item: re-emit the exact tombstone under
                        // the pending transition's durable operation identity
                        // so the plan commits what the transition intends.
                        Some(state)
                            if state.kind == ItemKind::File
                                && state.item_id == agreed_item_id(&work.record.agreed) =>
                        {
                            emit_tombstone(path, state, pending.operation_id, paths, overlay);
                        }
                        Some(_) => overlay.drift += 1,
                        // The user removed the object and the committed
                        // catalog agrees the path is gone: settle.
                        None => {
                            let deletion = AgreedDeletion {
                                item_id: agreed_item_id(&work.record.agreed),
                                revision: pending.operation_id,
                            };
                            match settle_proved_deletion(ctx, path, work, &deletion).await {
                                Ok(_) => {}
                                // A peer installed its own transition between
                                // the proving observation and the CAS: its
                                // recovery evidence survives and this path is
                                // re-planned next round.
                                Err(OrdinaryError::Stale) => overlay.drift += 1,
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    Ok(())
                }
                Some(object) => {
                    step_cleanup_present(
                        ctx, path, &object, work, pending, committed, paths, overlay,
                    )
                    .await
                }
            }
        }
        TransitionKind::Adopt | TransitionKind::Publish | TransitionKind::Restore => {
            // A content transition settles only when the committed catalog
            // carries its exact bytes at this path. Until then the same
            // durable identity resumes: an interrupted adoption re-emits its
            // catalog delta, an interrupted publication is re-driven by the
            // publish pass. A destination that no longer holds the
            // transition's bytes while the catalog never carried them means
            // the transition was superseded by observed reality.
            let Some((desired_size, desired_sha256)) = content_of(&pending.desired) else {
                overlay.drift += 1;
                return Ok(());
            };
            // Recovery after the publishing device went offline: the shared
            // intended item/version/operation evidence (or this device's
            // legacy local staging) proves the exact transition landed and
            // committed. Equal bytes under another catalog binding are not
            // proof. An uncommitted or differently bound transition is never
            // taken over.
            if let Some(state) = live.as_ref().filter(|state| {
                state.content_size == Some(desired_size)
                    && state.content_sha256 == Some(desired_sha256)
                    && transition_binds_committed(work, pending, state)
            }) {
                match verify_destination(ctx, path, desired_size, &desired_sha256).await? {
                    DestinationCheck::Matched(object) => {
                        // The same digest-proving GET that authorizes
                        // settlement also freezes the next replacement's
                        // destination guard, including on a second device.
                        overlay.guards.insert(
                            path.clone(),
                            Some(ordinary_agreement::destination(&object, desired_sha256)),
                        );
                        match settle_adopted(
                            ctx,
                            path,
                            work,
                            state,
                            desired_size,
                            desired_sha256,
                            &object.validator,
                        )
                        .await
                        {
                            Ok(()) => {}
                            // A peer installed its own transition between
                            // the proving GET and the CAS: its recovery
                            // evidence survives, this path is re-planned
                            // next round.
                            Err(OrdinaryError::Stale) => overlay.drift += 1,
                            Err(error) => return Err(error),
                        }
                    }
                    // A Hub edit arrived after the `HEAD` commit carried
                    // these bytes: the observed content is the ordinary truth
                    // and is adopted under a fresh transition — never drifted
                    // past forever. But bytes this transition's own recorded
                    // evidence proves (the dead write the repair replaces)
                    // are never a peer edit: the settled content is re-driven
                    // under that recorded validator while the key proves them.
                    DestinationCheck::Different(observed) => {
                        let own = pending
                            .evidence
                            .destination
                            .as_ref()
                            .filter(|destination| {
                                destination.size == observed.size
                                    && destination.validator == observed.validator
                            })
                            .map(|destination| (destination.size, destination.sha256));
                        if let Some((_, own_sha256)) = own {
                            repair_superseded_write(
                                ctx,
                                path,
                                work,
                                state,
                                &observed,
                                &own_sha256,
                                overlay,
                            )
                            .await?;
                        } else {
                            import_ordinary(
                                ctx,
                                source,
                                path,
                                listed,
                                Some(work.clone()),
                                committed,
                                paths,
                                overlay,
                            )
                            .await?;
                        }
                    }
                    // A Hub removal arrived after the `HEAD` commit carried
                    // these bytes: reconcile it exactly like a directly
                    // observed Hub-side deletion.
                    DestinationCheck::Absent => {
                        overlay.guards.insert(path.clone(), None);
                        record_hub_removal(ctx, path, Some(work), state, paths, overlay).await?;
                    }
                }
                return Ok(());
            }
            // Without shared committed proof or this device's own staging
            // evidence the transition remains another device's work in
            // flight: it is never duplicated or settled on its behalf.
            let Some(staging) = work.staging.clone() else {
                overlay.drift += 1;
                return Ok(());
            };
            // Only this device's own staged work steps its transition: the
            // staging must be bound to this exact pending operation. Settled
            // leftovers or another device's staging never settle, re-emit or
            // replace under a newer transition.
            if staging.operation_id != *pending.operation_id.as_uuid() {
                // A replacement journal can survive beside a shared record
                // that still names the previous operation. It is not proof of
                // that operation and must never replay it; revalidate the
                // proposed ordinary winner through the normal import path.
                if staging.pre_cas_journal {
                    return import_ordinary(
                        ctx,
                        source,
                        path,
                        listed,
                        Some(work.clone()),
                        committed,
                        paths,
                        overlay,
                    )
                    .await;
                }
                overlay.drift += 1;
                return Ok(());
            }
            let observed = ctx.remote.observe_ordinary(path, ctx.cancel).await?;
            // The destination state that proves the transition's bytes: the
            // validator is captured from the GET that proved the digest, not
            // from the earlier HEAD. `staging.validator` is consulted only
            // because it is set after a successful PUT or a digest-proving
            // GET — never from a dispatched guard, which after an unlanded
            // same-size replacement proves nothing about the desired digest.
            let mut proven: Option<OrdinaryObject> = None;
            if let Some(object) = &observed
                && object.size == desired_size
            {
                if staging.validator.as_deref() == Some(object.validator.as_str()) {
                    proven = Some(object.clone());
                } else if let DestinationCheck::Matched(matched) =
                    verify_destination(ctx, path, desired_size, &desired_sha256).await?
                {
                    proven = Some(matched);
                }
            }
            if let Some(proven) = proven {
                // The bytes are at the key (or already its source) and only
                // the commit is missing: the same identity resumes. The
                // proven object is this pass's destination guard for the
                // path.
                overlay.guards.insert(
                    path.clone(),
                    Some(ordinary_agreement::destination(&proven, desired_sha256)),
                );
                // A crash between the PUT and validator persistence resumes
                // here. The replay GET now proves the destination, so persist
                // that validator and release the PUT's staged copy before any
                // sibling needs the same one-file staging budget. Immutable
                // object and operation evidence remains bound to the replay.
                let recovered = if matches!(
                    pending.kind,
                    TransitionKind::Publish | TransitionKind::Restore
                ) {
                    let mut proved_staging = staging.clone();
                    proved_staging.validator = Some(proven.validator.clone());
                    proved_staging.snapshot_id = None;
                    Some(
                        ordinary_agreement::record_staging(
                            ctx.state,
                            ctx.connection,
                            path,
                            work,
                            &proved_staging,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let work = recovered.as_ref().unwrap_or(work);
                let staging = work.staging.clone().ok_or(OrdinaryError::Format)?;
                // The observed bytes are exactly this device's own dispatched
                // key write. While its publication is unresolved the write
                // stays bound to that operation's resolution — never
                // re-imported as a peer edit and never re-emitted as a catalog
                // mutation. Once the operation resolved, the committed catalog
                // decides what the key must hold: its content carried means the
                // write settled (bookkeeping only), while proven different
                // content is a supersession — the dead write is replaced by
                // that settled content under the very validator that proved
                // it. A key carrying different observed bytes is a genuine
                // peer edit and imports normally.
                match own_dispatched_write(ctx, work, desired_size, &desired_sha256).await? {
                    None => {}
                    Some(own) => {
                        let carried = live.as_ref().is_some_and(|state| {
                            state.content_size == Some(desired_size)
                                && state.content_sha256 == Some(desired_sha256)
                        });
                        match (own, carried) {
                            (OwnWrite::Unresolved, _) => {
                                // Bound to its own operation's resolution.
                                overlay.drift += 1;
                                return Ok(());
                            }
                            (OwnWrite::Resolved, true) => {
                                // Verified byte agreement with the committed
                                // binding settles first: equal bytes under a
                                // re-bound version/revision settle onto that
                                // current binding instead of drifting forever.
                                if let Some(state) = live.as_ref() {
                                    match settle_adopted(
                                        ctx,
                                        path,
                                        work,
                                        state,
                                        desired_size,
                                        desired_sha256,
                                        &proven.validator,
                                    )
                                    .await
                                    {
                                        Ok(()) => {}
                                        Err(OrdinaryError::Stale) => overlay.drift += 1,
                                        Err(error) => return Err(error),
                                    }
                                } else {
                                    overlay.drift += 1;
                                }
                                return Ok(());
                            }
                            (OwnWrite::Resolved, false) => {
                                if let Some(state) = live.as_ref().filter(|state| {
                                    state.kind == ItemKind::File
                                        && state.content_size.is_some()
                                        && state.content_sha256.is_some()
                                }) {
                                    repair_superseded_write(
                                        ctx,
                                        path,
                                        work,
                                        state,
                                        &proven,
                                        &desired_sha256,
                                        overlay,
                                    )
                                    .await?;
                                } else {
                                    // No live occupant at the old path is not
                                    // deletion proof: HEAD may have moved this
                                    // identity while its resolved ordinary write
                                    // remained behind. Classify by the pending
                                    // item's identity in the immutable committed
                                    // namespace, never by the old path's absence.
                                    let item_id = agreed_item_id(&work.record.agreed);
                                    let destination = historical_paths
                                        .live_location(item_id)
                                        .filter(|(destination, state)| {
                                            *destination != path && state.kind == ItemKind::File
                                        })
                                        .map(|(destination, state)| {
                                            (destination.clone(), state.clone())
                                        });
                                    let cleanup = if let Some((destination, state)) = destination {
                                        let expected =
                                            match (state.content_size, state.content_sha256) {
                                                (Some(size), Some(sha256)) => Some((size, sha256)),
                                                _ => None,
                                            };
                                        let safe = match expected {
                                            Some((size, sha256)) => matches!(
                                                verify_destination(
                                                    ctx,
                                                    &destination,
                                                    size,
                                                    &sha256,
                                                )
                                                .await?,
                                                DestinationCheck::Matched(_)
                                            ),
                                            None => false,
                                        };
                                        Some((
                                            TransitionKind::RenameCleanup,
                                            DesiredState::RenameCleanup { destination },
                                            expected.map(|(size, sha256)| CandidateEvidence {
                                                upload_id: None,
                                                size,
                                                sha256,
                                            }),
                                            safe.then(|| MANUAL_REMOVE_OLD_NAME.to_owned()),
                                        ))
                                    } else if historical_paths.deleted_at(path, item_id).is_some() {
                                        // Only this identity's actual tombstone
                                        // authorizes plain deletion cleanup.
                                        Some((
                                            TransitionKind::Delete,
                                            DesiredState::Deleted,
                                            None,
                                            Some(MANUAL_DELETE_PATH.to_owned()),
                                        ))
                                    } else {
                                        None
                                    };
                                    if let Some((kind, desired, candidate, action)) = cleanup {
                                        ordinary_agreement::record_pending(
                                            ctx.state,
                                            ctx.remote,
                                            ctx.connection,
                                            &ctx.binding,
                                            path,
                                            Some(work),
                                            item_id,
                                            kind,
                                            desired,
                                            TransitionEvidence {
                                                candidate,
                                                destination: Some(ordinary_agreement::destination(
                                                    &proven,
                                                    desired_sha256,
                                                )),
                                            },
                                            action,
                                            None,
                                            Some(pending.operation_id),
                                            ctx.cancel,
                                        )
                                        .await?;
                                    } else {
                                        overlay.drift += 1;
                                    }
                                }
                                return Ok(());
                            }
                        }
                    }
                }
                match ordinary_agreement::bound_object(pending, &staging) {
                    // The staging is bound to this exact transition
                    // (operation, upload, size and digest all match its
                    // recorded candidate): the exact catalog mutation the
                    // already-landed bytes intend — a conflict copy whose
                    // `HEAD` race was lost included — re-emits from the
                    // durable evidence instead of drifting.
                    Some(object) => {
                        if reemit_transition(ctx, path, work, &object, paths, overlay).await? {
                            // The edit merged onto the identity's current
                            // committed location (a peer's committed move
                            // stands): the transition's content is preserved
                            // there, and this staged path's record settles
                            // against verified observed reality — whatever
                            // its key still holds becomes ordinary content at
                            // this exact path, never a drag-back of the moved
                            // item.
                            settle_observed_reality(
                                ctx,
                                source,
                                path,
                                work,
                                live.as_ref(),
                                observed.as_ref(),
                                listed,
                                committed,
                                paths,
                                overlay,
                            )
                            .await?;
                        }
                    }
                    // This device's own adoption without usable staged object
                    // evidence completes through a fresh verified import. A
                    // publication without its exact evidence waits for the
                    // publish pass to re-drive it under its own durable
                    // identities — never a duplicate immutable upload.
                    None => match pending.kind {
                        TransitionKind::Adopt => {
                            import_ordinary(
                                ctx,
                                source,
                                path,
                                listed,
                                Some(work.clone()),
                                committed,
                                paths,
                                overlay,
                            )
                            .await?
                        }
                        _ => overlay.drift += 1,
                    },
                }
                return Ok(());
            }
            // Unchanged since this operation dispatched: the destination
            // still holds the exact state the dispatched guard named. Not
            // superseded — the interrupted publication is re-driven by the
            // publish pass under that same guard, and its bytes are never
            // mistaken for the transition's desired digest (the guard proves
            // the destination's identity, not ours).
            if let (Some(object), Some(dispatched)) = (&observed, &pending.evidence.destination)
                && object.size == dispatched.size
                && object.validator == dispatched.validator
            {
                overlay
                    .guards
                    .insert(path.clone(), Some(dispatched.clone()));
                overlay.drift += 1;
                return Ok(());
            }
            // The same bytes are already safe in the catalog (a preserved
            // conflict copy): the transition's content is preserved and the
            // record settles against **verified** observed reality.
            let safe_elsewhere = paths.values().any(|state| {
                !state.deleted
                    && state.content_size == Some(desired_size)
                    && state.content_sha256 == Some(desired_sha256)
            });
            if safe_elsewhere {
                return settle_observed_reality(
                    ctx,
                    source,
                    path,
                    work,
                    live.as_ref(),
                    observed.as_ref(),
                    listed,
                    committed,
                    paths,
                    overlay,
                )
                .await;
            }
            // Superseded by observed content at this exact path (or the key
            // vanished): adopt what is actually there under a fresh
            // transition, or reconcile the observed removal. Nothing is
            // deleted and nothing is overwritten.
            match observed {
                Some(_) => {
                    // `import_ordinary` releases any superseded Publish or
                    // Restore PUT copy before winner staging, while retaining
                    // its immutable object and operation evidence until the
                    // superseding adoption is installed.
                    import_ordinary(
                        ctx,
                        source,
                        path,
                        listed,
                        Some(work.clone()),
                        committed,
                        paths,
                        overlay,
                    )
                    .await
                }
                None => {
                    // The key vanished under the transition: the observed
                    // absence is the destination guard captured for planning,
                    // and the removal is reconciled against the committed
                    // catalog — never drifted past forever.
                    overlay.guards.insert(path.clone(), None);
                    settle_observed_reality(
                        ctx,
                        source,
                        path,
                        work,
                        live.as_ref(),
                        None,
                        listed,
                        committed,
                        paths,
                        overlay,
                    )
                    .await
                }
            }
        }
    }
}

/// True only when the committed item is the exact catalog mutation the
/// pending transition intended. Shared intent lets any device prove that
/// binding; legacy records fall back to the originating device's staging.
/// Equal bytes under a different item, version, or item revision are not
/// settlement proof.
fn transition_binds_committed(
    work: &AgreementWork,
    pending: &PendingTransition,
    state: &ItemState,
) -> bool {
    if let Some(intent) = &pending.intent {
        return intent.item_id == state.item_id
            && Some(intent.version_id) == state.content_version_id
            && intent.catalog_operation == state.item_revision;
    }
    // Records written before intent was shared retain the originating
    // device's local recovery path. A second device leaves those legacy
    // transitions pending rather than guessing from equal bytes.
    let Some(staging) = work.staging.as_ref() else {
        return false;
    };
    staging.operation_id == *pending.operation_id.as_uuid()
        && staging.item_id.and_then(|id| ItemId::from_uuid(id).ok()) == Some(state.item_id)
        && Some(staging.version_id) == state.content_version_id.map(|id| *id.as_uuid())
        && state.item_revision
            == staging
                .catalog_operation
                .and_then(|id| OperationId::from_uuid(id).ok())
                .unwrap_or(pending.operation_id)
}

/// The exact content one content transition drives the path toward.
fn content_of(desired: &DesiredState) -> Option<(u64, Sha256Digest)> {
    match desired {
        DesiredState::Content { size, sha256 } => Some((*size, *sha256)),
        _ => None,
    }
}

/// Settles one content transition against the committed catalog's exact
/// bytes and the strong validator the destination was last verified with.
async fn settle_adopted<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    state: &ItemState,
    size: u64,
    sha256: Sha256Digest,
    validator: &str,
) -> Result<(), OrdinaryError> {
    let content = AgreedContent {
        size,
        sha256,
        validator: validator.to_owned(),
        item_id: state.item_id,
        // The exact committed version evidence: a settle never mints an
        // identity the catalog does not carry.
        version_id: state.content_version_id.ok_or(OrdinaryError::Format)?,
        revision: state.content_operation,
    };
    ordinary_agreement::settle_present(
        &ordinary_agreement::AgreementContext::new(
            ctx.state,
            ctx.remote,
            ctx.connection,
            ctx.cancel,
        ),
        &ctx.binding,
        path,
        work,
        &content,
        work.staging.as_ref(),
    )
    .await
    .map(|_| ())
}

/// Settles a superseded transition against **verified** observed reality:
/// `Deleted` only when the catalog and the key both agree the path is gone;
/// `Present` only when the destination bytes hash-verify against the
/// catalog's exact content. Everything else stays pending or becomes a fresh
/// import — a size-only match never settles anything.
#[allow(clippy::too_many_arguments)]
async fn settle_observed_reality<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    source: &OrdinaryPath,
    path: &OrdinaryPath,
    work: &AgreementWork,
    live: Option<&ItemState>,
    observed: Option<&OrdinaryObject>,
    listed: Option<&OrdinaryEntry>,
    committed: Option<ItemState>,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    match (live, observed) {
        (None, None) => {
            overlay.guards.insert(path.clone(), None);
            let deletion = AgreedDeletion {
                item_id: agreed_item_id(&work.record.agreed),
                revision: work
                    .record
                    .pending
                    .as_ref()
                    .map(|pending| pending.operation_id)
                    .unwrap_or_default(),
            };
            match ordinary_agreement::settle_deleted(
                &ordinary_agreement::AgreementContext::new(
                    ctx.state,
                    ctx.remote,
                    ctx.connection,
                    ctx.cancel,
                ),
                &ctx.binding,
                path,
                work,
                &deletion,
            )
            .await
            {
                Ok(_) => Ok(()),
                Err(OrdinaryError::Stale) => {
                    overlay.drift += 1;
                    Ok(())
                }
                Err(error) => Err(error),
            }
        }
        (Some(state), Some(_)) => {
            let (Some(size), Some(sha256)) = (state.content_size, state.content_sha256) else {
                overlay.drift += 1;
                return Ok(());
            };
            match verify_destination(ctx, path, size, &sha256).await? {
                DestinationCheck::Matched(object) => {
                    overlay.guards.insert(
                        path.clone(),
                        Some(ordinary_agreement::destination(&object, sha256)),
                    );
                    let content = AgreedContent {
                        size,
                        sha256,
                        validator: object.validator.clone(),
                        item_id: state.item_id,
                        version_id: state.content_version_id.ok_or(OrdinaryError::Format)?,
                        revision: state.content_operation,
                    };
                    match ordinary_agreement::settle_present(
                        &ordinary_agreement::AgreementContext::new(
                            ctx.state,
                            ctx.remote,
                            ctx.connection,
                            ctx.cancel,
                        ),
                        &ctx.binding,
                        path,
                        work,
                        &content,
                        work.staging.as_ref(),
                    )
                    .await
                    {
                        Ok(_) => Ok(()),
                        Err(OrdinaryError::Stale) => {
                            overlay.drift += 1;
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                }
                // The key holds different bytes than the catalog claims and
                // this transition's own bytes are elsewhere: third-party
                // content at this exact path, preserved by a fresh import.
                DestinationCheck::Different(_) => {
                    import_ordinary(
                        ctx,
                        source,
                        path,
                        listed,
                        Some(work.clone()),
                        committed,
                        paths,
                        overlay,
                    )
                    .await
                }
                // One absence mid-check is never a deletion proof; the next
                // pass observes the key up front and reconciles whatever it
                // finds. The transition stays pending.
                DestinationCheck::Absent => {
                    overlay.guards.insert(path.clone(), None);
                    overlay.drift += 1;
                    Ok(())
                }
            }
        }
        (Some(state), None) => {
            // The key vanished while the catalog still has the path: a
            // directly observed Hub removal, reconciled exactly like any
            // other one (the tombstone settles only after the commit plus a
            // later direct observation confirm it) — never drifted past
            // forever.
            overlay.guards.insert(path.clone(), None);
            record_hub_removal(ctx, path, Some(work), state, paths, overlay).await
        }
        (None, Some(_)) => {
            // The catalog has no live item at the path and the key holds
            // bytes: fresh ordinary content at this exact path.
            import_ordinary(
                ctx,
                source,
                path,
                listed,
                Some(work.clone()),
                committed,
                paths,
                overlay,
            )
            .await
        }
    }
}

/// Replays the directory operation that solely carried a child's move. The
/// child's content is already at its new ordinary key; its unchanged catalog
/// record needs no synthetic delta. Several moved children may replay the
/// same parent operation, so an exact already-emitted operation is reused.
fn reemit_ancestor_move(
    path: &OrdinaryPath,
    object: &ObjectRef,
    evidence: &AncestorMoveEvidence,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<bool, OrdinaryError> {
    let item_id = ItemId::from_uuid(evidence.item_id).map_err(|_| OrdinaryError::Format)?;
    let parent_id = evidence
        .parent_id
        .map(ItemId::from_uuid)
        .transpose()
        .map_err(|_| OrdinaryError::Format)?;
    let item_revision =
        OperationId::from_uuid(evidence.item_revision).map_err(|_| OrdinaryError::Format)?;
    let content_operation =
        OperationId::from_uuid(evidence.content_operation).map_err(|_| OrdinaryError::Format)?;
    let location_operation =
        OperationId::from_uuid(evidence.location_operation).map_err(|_| OrdinaryError::Format)?;
    let old_revision =
        OperationId::from_uuid(evidence.old_revision).map_err(|_| OrdinaryError::Format)?;
    let target = OrdinaryPath::new(evidence.path.clone())
        .map_err(|error| OrdinaryError::Plan(error.to_string()))?;
    let record = ItemRecord {
        item_id,
        parent_id,
        name: evidence.name.clone(),
        kind: ItemKind::Directory,
        item_revision,
        content_version_id: None,
        deleted: false,
        content_operation,
        location_operation,
        deletion_operation: None,
    };
    if let Some(existing) = overlay.ops.iter().find(|op| op.record.item_id == item_id) {
        if existing.record == record {
            overlay
                .adopted
                .insert(path.clone(), (object.size, object.sha256));
        } else {
            overlay.drift += 1;
        }
        return Ok(false);
    }
    let current = paths.live_location(item_id);
    let still_at_decision = current.is_some_and(|(location, state)| {
        location.as_str() == evidence.prior_path && state.item_revision == old_revision
    });
    if !still_at_decision {
        overlay.drift += 1;
        return Ok(false);
    }
    let state = ItemState::from_record(&record, None, None)
        .map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))?;
    paths.insert(target, state);
    overlay.ops.push(RemoteOp {
        record,
        change: ChangeKind::Location,
        old_revision: Some(old_revision),
    });
    overlay
        .adopted
        .insert(path.clone(), (object.size, object.sha256));
    Ok(false)
}

/// Re-emits one interrupted content transition's exact catalog delta (the
/// same durable operation identity, catalog identity, parent identities,
/// version and canonical display metadata the transition recorded before its
/// effects) so the plan commits exactly what its already-landed bytes intend —
/// a conflict copy whose `HEAD` race was lost included. Nothing is re-uploaded
/// and no identity or timestamp is ever minted again on replay.
///
/// The staged identity is checked against its current committed location
/// before any emission: when the item moved since this transition dispatched
/// (a peer's committed move), the content mutation re-emits at the identity's
/// **current** location — the peer's move stands and the edit merges onto it —
/// and this function returns `true` so the caller settles the staged path's
/// own record against verified observed reality. The transition's own location
/// change (a rename) re-emits at its staged path unchanged.
async fn reemit_transition<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    object: &ObjectRef,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<bool, OrdinaryError> {
    let pending = work.record.pending.as_ref().ok_or(OrdinaryError::Format)?;
    let staging = work.staging.as_ref().ok_or(OrdinaryError::Format)?;
    if let Some(evidence) = staging.ancestor_move.as_ref() {
        return reemit_ancestor_move(path, object, evidence, paths, overlay);
    }
    let version_id = VersionId::from_uuid(staging.version_id).expect("a UUID is never nil");
    // The exact catalog operation identity of the original mutation — the
    // plan's for a publication, this transition's own for an adoption — so
    // the replayed record is the very same record.
    let revision = staging
        .catalog_operation
        .and_then(|id| OperationId::from_uuid(id).ok())
        .unwrap_or(pending.operation_id);
    // Check the staged identity against its current committed location before
    // re-emission: the frozen pre-mutation location differs from where the
    // namespace carries the identity only when a peer committed a move in
    // between, and a re-emission never undoes it.
    let staged_identity = staging.item_id.and_then(|id| ItemId::from_uuid(id).ok());
    let prior_path = staging.prior_path.as_deref().unwrap_or(path.as_str());
    let committed_location = staged_identity
        .and_then(|id| paths.live_location(id))
        .map(|(location, state)| (location.clone(), state.location_operation));
    let merged = committed_location
        .as_ref()
        .is_some_and(|(location, _)| location.as_str() != prior_path);
    let target = match &committed_location {
        Some((location, _)) if merged => location.clone(),
        _ => path.clone(),
    };
    // Created and revived parent directories are emitted before the file
    // operation, exactly as the original attempt emitted them, under the same
    // durable operation identity and the very same parent identities. A merge
    // follows the identity's current location, whose parents are the ones the
    // namespace already carries.
    let planned: Vec<(usize, ItemId)> = if merged {
        parent_plan(ctx.workspace, &target, paths, &ctx.local_paths, &[])
    } else {
        staging
            .parent_ids
            .iter()
            .enumerate()
            .filter_map(|(index, id)| Some((index + 1, ItemId::from_uuid(*id).ok()?)))
            .collect()
    };
    let planned = if planned.is_empty() {
        parent_plan(ctx.workspace, &target, paths, &ctx.local_paths, &[])
    } else {
        planned
    };
    let emitted_depths = emitted_parent_depths(&target, paths);
    let old_revision = paths.get(&target).map(|state| state.item_revision);
    let item_id = resolved_item_id(
        ctx.workspace,
        &target,
        None,
        paths,
        &ctx.local_paths,
        staging.item_id,
    );
    let mut builder = paths.merged();
    drop_freed_names(&target, &mut builder);
    let (mut record, parents) = ordinary_file_record(
        ctx.workspace,
        ctx.root_item,
        &target,
        version_id,
        revision,
        &mut builder,
    )?;
    record.item_id = item_id;
    // A merge carries the content mutation only: the location the peer
    // committed stands, and its operation stays the location's author.
    if merged {
        record.location_operation = committed_location
            .as_ref()
            .expect("a merge has a committed location")
            .1;
    }
    emit_parents(
        &target,
        &mut record,
        parents,
        &emitted_depths,
        &planned,
        paths,
        overlay,
    )?;
    let state = ItemState::from_record(&record, Some(object.sha256), Some(object.size))
        .map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))?;
    if !merged {
        paths.insert(target.clone(), state);
    }
    overlay.ops.push(RemoteOp {
        record,
        change: ChangeKind::Create,
        old_revision,
    });
    // The canonical immutable version metadata this replay renders — the
    // exact name and timestamp the original transition minted, never a later
    // path's name — so the re-emitted record is byte-identical to the
    // immutable record and passes its conflict check. A renamed file never
    // emits its old version ID under the new display name.
    let display_name = match &staging.display_name {
        Some(name) => name.clone(),
        // Legacy evidence without a frozen display name: reuse the canonical
        // immutable version record itself.
        None => {
            match crate::sync::remote::version_record(
                ctx.remote,
                ctx.workspace,
                version_id,
                ctx.cancel,
            )
            .await
            {
                Ok(record) => record.display.name,
                Err(RemoteError::RemoteContentUnavailable) => path.name().to_owned(),
                Err(error) => return Err(error.into()),
            }
        }
    };
    overlay.versions.push(PlannedVersion {
        version_id,
        object: object.clone(),
        display: DisplayMetadata {
            name: display_name,
            modified_at: staging
                .display_time
                .clone()
                .filter(|value| is_canonical_timestamp(value))
                .unwrap_or_else(|| display_time(staging.modified.as_ref())),
        },
    });
    if !merged {
        overlay
            .adopted
            .insert(target.clone(), (object.size, object.sha256));
    }
    Ok(merged)
}

/// The intended final destination digest of a rename cleanup. New records
/// carry it explicitly as candidate evidence; the committed destination is a
/// fallback for an older record, provided it still names the same item.
fn cleanup_destination_content(
    work: &AgreementWork,
    pending: &PendingTransition,
    paths: &Occupancy,
) -> Option<(u64, Sha256Digest)> {
    let DesiredState::RenameCleanup { destination } = &pending.desired else {
        return None;
    };
    if let Some(proof) = pending
        .evidence
        .candidate
        .as_ref()
        .filter(|proof| proof.upload_id.is_none())
    {
        return Some((proof.size, proof.sha256));
    }
    paths.get(destination).and_then(|state| {
        (!state.deleted
            && state.kind == ItemKind::File
            && state.item_id == agreed_item_id(&work.record.agreed))
        .then_some((state.content_size?, state.content_sha256?))
    })
}

async fn cleanup_destination_is_safe<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    work: &AgreementWork,
    pending: &PendingTransition,
    paths: &Occupancy,
) -> Result<bool, OrdinaryError> {
    let DesiredState::RenameCleanup { destination } = &pending.desired else {
        return Ok(false);
    };
    let Some((size, sha256)) = cleanup_destination_content(work, pending, paths) else {
        return Ok(false);
    };
    Ok(matches!(
        verify_destination(ctx, destination, size, &sha256).await?,
        DestinationCheck::Matched(_)
    ))
}

/// Applies the current safety premise to the instruction. Writable devices
/// share the withdrawal/restoration by CAS; read-only devices update only
/// their local projection and never dispatch a control or user-key write.
async fn update_cleanup_instruction<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    pending: &PendingTransition,
    safe: bool,
) -> Result<AgreementWork, OrdinaryError> {
    let marker = match pending.kind {
        TransitionKind::Delete => MANUAL_DELETE_PATH,
        TransitionKind::RenameCleanup => MANUAL_REMOVE_OLD_NAME,
        _ => return Err(OrdinaryError::Format),
    };
    let action = safe.then(|| marker.to_owned());
    if pending.manual_action == action || !ctx.writable {
        // A same-marker update is still meaningful: `load` deliberately kept
        // an earlier local suppression hidden while these object checks ran.
        // Only now may the status-visible projection expose the shared marker.
        return ordinary_agreement::mirror_manual_action(
            ctx.state,
            ctx.connection,
            path,
            work,
            action,
        )
        .await;
    }
    // Withdrawal is safety-critical locally even when the shared CAS loses.
    // Suppress the status-visible instruction before the remote write; `load`
    // preserves that suppression across reopen until fresh object proof
    // restores it. Restoration, conversely, becomes visible only after CAS.
    let decided = if action.is_none() && pending.manual_action.is_some() {
        ordinary_agreement::mirror_manual_action(ctx.state, ctx.connection, path, work, None)
            .await?
    } else {
        work.clone()
    };
    ordinary_agreement::record_pending(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        Some(&decided),
        agreed_item_id(&decided.record.agreed),
        pending.kind,
        pending.desired.clone(),
        pending.evidence.clone(),
        action,
        decided.staging.clone(),
        Some(pending.operation_id),
        ctx.cancel,
    )
    .await
}

/// Native proof of a rename cleanup's destination: a fresh direct exact-key
/// content identity must bind to the committed version carrying the intended
/// final digest. Missing or unproven evidence suppresses the instruction.
async fn native_cleanup_destination_is_safe<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    work: &AgreementWork,
    pending: &PendingTransition,
    paths: &Occupancy,
) -> bool {
    let DesiredState::RenameCleanup { destination } = &pending.desired else {
        return false;
    };
    let Some((size, sha256)) = cleanup_destination_content(work, pending, paths) else {
        return false;
    };
    let Some(state) = paths.get(destination).filter(|state| {
        !state.deleted
            && state.kind == ItemKind::File
            && state.content_size == Some(size)
            && state.content_sha256 == Some(sha256)
    }) else {
        return false;
    };
    let Some(version_id) = state.content_version_id else {
        return false;
    };
    native_path_matches(ctx, destination, size, &sha256, version_id).await
}

/// Revalidates a read-only device's pending removal against native content
/// identities bound to immutable version records for both the source and, for
/// a rename, its intended final destination. Read-only storage has no
/// supplemental ordinary-object transport, so neither proof may depend on it.
/// Missing or unproven evidence suppresses the instruction locally while the
/// transition remains pending; a same-size replacement is different content.
async fn revalidate_read_only_removal<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    paths: &Occupancy,
) -> Result<AgreementWork, OrdinaryError> {
    let Some(pending) = work.record.pending.as_ref() else {
        return Ok(work.clone());
    };
    if !matches!(
        pending.kind,
        TransitionKind::Delete | TransitionKind::RenameCleanup
    ) {
        return Ok(work.clone());
    }
    // A previously proven marker becomes unproven as soon as this round's
    // revalidation starts. Withdraw the status projection before either
    // native request can block or fail; only complete positive proof below
    // may restore it.
    ordinary_agreement::mirror_manual_action(ctx.state, ctx.connection, path, work, None)
        .await
        .or_else(|error| match error {
            // The mirror row holds this device's local settlement a revision
            // ahead of this shared record: no projection can land on it, the
            // path simply stays pending this round and nothing is claimed
            // current.
            OrdinaryError::Stale => Ok(work.clone()),
            error => Err(error),
        })?;
    let source_safe = match (&work.record.agreed, pending.evidence.destination.as_ref()) {
        (AgreedState::Present(content), Some(expected))
            if expected.size == content.size && expected.sha256 == content.sha256 =>
        {
            native_path_matches(
                ctx,
                path,
                expected.size,
                &expected.sha256,
                content.version_id,
            )
            .await
        }
        _ => false,
    };
    let destination_safe = if source_safe {
        match pending.kind {
            TransitionKind::Delete => true,
            TransitionKind::RenameCleanup => {
                native_cleanup_destination_is_safe(ctx, work, pending, paths).await
            }
            _ => false,
        }
    } else {
        false
    };
    update_cleanup_instruction(ctx, path, work, pending, source_safe && destination_safe)
        .await
        .or_else(|error| match error {
            // As above: a mirror row ahead of this shared record takes no
            // projection and the path stays pending, never current.
            OrdinaryError::Stale => Ok(work.clone()),
            error => Err(error),
        })
}

/// The cleanup target still holds bytes. An unchanged old name awaiting
/// manual removal is never re-imported; changed bytes at the old name are
/// genuine new content and supersede the cleanup.
#[allow(clippy::too_many_arguments)]
async fn step_cleanup_present<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    object: &OrdinaryObject,
    work: &AgreementWork,
    pending: &PendingTransition,
    committed: Option<ItemState>,
    paths: &mut Occupancy,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let expected = pending.evidence.destination.as_ref();
    // The unchanged old name is proven by its exact bytes; the guard evidence
    // comes from the GET that proved the digest — a same-size replacement
    // between the HEAD and the GET never carries the earlier HEAD's
    // validator.
    let unchanged: Option<(OrdinaryObject, Sha256Digest)> = match expected {
        Some(destination) if destination.size == object.size => {
            if destination.validator == object.validator {
                Some((object.clone(), destination.sha256))
            } else {
                match verify_destination(ctx, path, destination.size, &destination.sha256).await? {
                    DestinationCheck::Matched(matched) => Some((matched, destination.sha256)),
                    DestinationCheck::Different(_) | DestinationCheck::Absent => None,
                }
            }
        }
        Some(_) | None => None,
    };
    if let Some((proved, sha256)) = unchanged {
        // The rename destination disappearing (or no longer holding the moved
        // bytes) withdraws the removal instruction: the content is no longer
        // safe at its new name and the user is never told to remove their only
        // copy. The instruction is revalidated against the destination before
        // it is retained.
        if let DesiredState::RenameCleanup { .. } = &pending.desired {
            let still_safe = cleanup_destination_is_safe(ctx, work, pending, paths).await?;
            update_cleanup_instruction(ctx, path, work, pending, still_safe).await?;
            if !still_safe {
                overlay.guards.insert(
                    path.clone(),
                    Some(ordinary_agreement::destination(&proved, sha256)),
                );
                overlay.drift += 1;
                return Ok(());
            }
        } else {
            // A fresh writable mirror starts suppressed just like a read-only
            // one. Only the exact source proof above may expose a Delete
            // instruction in its status projection.
            update_cleanup_instruction(ctx, path, work, pending, true).await?;
        }
        // The exact old name still holds the bytes the manual action names:
        // suppressed, stays pending, never re-imported, never up to date. The
        // verified destination state is the guard captured for planning.
        overlay.guards.insert(
            path.clone(),
            Some(ordinary_agreement::destination(&proved, sha256)),
        );
        overlay.drift += 1;
        return Ok(());
    }
    // The old name holds different bytes: the user replaced it. Withdraw the
    // now-unsafe instruction before any fallible import or staging admission;
    // a refused download must never leave a visible request to delete these
    // replacement bytes. Use the advanced writable revision for the adoption.
    let work = update_cleanup_instruction(ctx, path, work, pending, false).await?;
    import_ordinary(ctx, path, path, None, Some(work), committed, paths, overlay).await
}

// ---------------------------------------------------------------------------
// Overlay application
// ---------------------------------------------------------------------------

/// The synthetic overlay namespace: the committed catalog with this pass's
/// verified ordinary deltas applied. The planner merges against it; the
/// coalesced plan is rebased onto the real committed catalog afterwards.
pub(crate) fn overlay_view(
    committed: &CatalogView,
    overlay: &OrdinaryOverlay,
) -> Result<CatalogView, OrdinaryError> {
    apply_ops(committed, &overlay.ops, &overlay.versions)
}

/// Applies item mutations on one catalog view (used for the planning overlay
/// and for the final namespace of one plan).
pub(crate) fn apply_ops(
    view: &CatalogView,
    ops: &[RemoteOp],
    versions: &[PlannedVersion],
) -> Result<CatalogView, OrdinaryError> {
    let mut items: Vec<ItemState> = view.iter().cloned().collect();
    for op in ops {
        let (sha256, size) = match op.record.content_version_id {
            Some(version) => {
                if let Some(planned) = versions
                    .iter()
                    .find(|planned| planned.version_id == version)
                {
                    (Some(planned.object.sha256), Some(planned.object.size))
                } else if let Some(existing) = items
                    .iter()
                    .find(|state| state.content_version_id == Some(version))
                {
                    (existing.content_sha256, existing.content_size)
                } else {
                    (None, None)
                }
            }
            None => (None, None),
        };
        let state = ItemState::from_record(&op.record, sha256, size)
            .map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))?;
        match items
            .iter_mut()
            .find(|existing| existing.item_id == state.item_id)
        {
            Some(existing) => *existing = state,
            None => items.push(state),
        }
    }
    CatalogView::new(items).map_err(|error| OrdinaryError::Rejected(format!("{error:?}")))
}

/// Coalesces the verified ordinary deltas with the planner's final claims:
/// one final mutation per item against the real committed revision, with
/// every conflict action and immutable content version preserved.
pub(crate) fn coalesce(
    actual: &CatalogView,
    overlay: &OrdinaryOverlay,
    planned: &mut ReconcilePlan,
) -> Result<(), OrdinaryError> {
    coalesce_plan(
        actual,
        &overlay.ops,
        &overlay.versions,
        &overlay.deferred,
        planned,
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The publication pass: final live content at the ordinary keys, before HEAD
// ---------------------------------------------------------------------------

/// Finds the deepest actual directory location operation that carried a
/// child from its old path to its new path. The child's unchanged catalog
/// record is deliberately not enough recovery evidence: replay must re-emit
/// this ancestor operation instead.
fn ancestor_move_for_child(
    before_path: &OrdinaryPath,
    after_path: &OrdinaryPath,
    batch_ops: &[RemoteOp],
    before_paths: &Occupancy,
    final_by_item: &BTreeMap<ItemId, (OrdinaryPath, ItemState)>,
) -> Option<AncestorMoveEvidence> {
    fn strictly_beneath(path: &OrdinaryPath, ancestor: &OrdinaryPath) -> bool {
        path.as_str()
            .strip_prefix(ancestor.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    batch_ops
        .iter()
        .filter(|op| op.record.kind == ItemKind::Directory && !op.record.deleted)
        .filter_map(|op| {
            let (prior_path, prior) = before_paths.live_location(op.record.item_id)?;
            let (final_path, _) = final_by_item.get(&op.record.item_id)?;
            (prior_path != final_path
                && strictly_beneath(before_path, prior_path)
                && strictly_beneath(after_path, final_path))
            .then(|| AncestorMoveEvidence {
                item_id: *op.record.item_id.as_uuid(),
                parent_id: op.record.parent_id.map(|id| *id.as_uuid()),
                name: op.record.name.clone(),
                prior_path: prior_path.as_str().to_owned(),
                path: final_path.as_str().to_owned(),
                old_revision: *prior.item_revision.as_uuid(),
                item_revision: *op.record.item_revision.as_uuid(),
                content_operation: *op.record.content_operation.as_uuid(),
                location_operation: *op.record.location_operation.as_uuid(),
            })
        })
        .max_by_key(|evidence| evidence.prior_path.len())
}

/// Publishes the final live content of **the selected commit batch's** file
/// items at their ordinary keys and records the cleanup transitions of the
/// paths the batch leaves — all before the `HEAD` commit of that batch.
///
/// Publication is batch-scoped: a later batch's keys (and the retained
/// payloads they materialize locally as write sources) wait for their own
/// later commit and can never block or inflate this one. Creates use
/// `If-None-Match: *`, replacements use `If-Match` on the planning-captured
/// strong validator, and an unknown write result is settled by the actual
/// destination bytes. Nothing here deletes or renames a remote key: those
/// transitions carry their exact manual action and stay pending.
pub(crate) async fn publish_ordinary<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    committed: &CatalogView,
    batch_ops: &[RemoteOp],
    versions: &[PlannedVersion],
    overlay: &OrdinaryOverlay,
    restore_items: &BTreeSet<ItemId>,
    captured: &BTreeMap<UploadId, StableSnapshot>,
) -> Result<OrdinaryPublication, OrdinaryError> {
    let mut publication = OrdinaryPublication::default();
    if !ctx.writable {
        return Ok(publication);
    }
    let final_view = apply_ops(committed, batch_ops, versions)?;
    let final_paths = Occupancy::from_view(&final_view, ctx.root_item)?;
    let before_paths = Occupancy::from_view(committed, ctx.root_item)?;
    let mut final_by_item: BTreeMap<ItemId, (OrdinaryPath, ItemState)> = BTreeMap::new();
    for (path, state) in final_paths.iter() {
        if !state.deleted {
            final_by_item.insert(state.item_id, (path.clone(), state.clone()));
        }
    }

    // 1. Every final live file item of the batch keeps its ordinary key
    //    current. Adopted paths already hold exactly their content and are
    //    never re-written.
    let mut jobs: Vec<KeyJob> = Vec::new();
    let mut seen: BTreeSet<ItemId> = BTreeSet::new();
    for op in batch_ops {
        if op.record.deleted || op.record.kind != ItemKind::File {
            continue;
        }
        let Some((path, item)) = final_by_item.get(&op.record.item_id).cloned() else {
            continue;
        };
        if !seen.insert(item.item_id) {
            continue;
        }
        // An adopted path is skipped only when the plan's final content is
        // exactly the adopted bytes (same size and SHA-256). A local conflict
        // winner at that path still publishes through a guarded replace.
        if overlay.adopted.get(&path).is_some_and(|(size, sha256)| {
            Some(*size) == item.content_size && Some(*sha256) == item.content_sha256
        }) {
            publication.unchanged += 1;
            continue;
        }
        // The local bytes are still being captured and the ordinary import
        // was deferred. Publishing this key now would overwrite the remote
        // object before the planner ever sees it; block the commit so the
        // next round can merge both sides as a conflict.
        if overlay.deferred.contains(&item.item_id) {
            publication.unlanded += 1;
            continue;
        }
        let (Some(version_id), Some(size), Some(sha256)) = (
            item.content_version_id,
            item.content_size,
            item.content_sha256,
        ) else {
            continue;
        };
        let kind = if restore_items.contains(&item.item_id) {
            TransitionKind::Restore
        } else {
            TransitionKind::Publish
        };
        // The retained payload of this exact content version: the batch's own
        // version record, or the committed version record for a move whose
        // content is unchanged.
        let (object, display) = match versions.iter().find(|v| v.version_id == version_id) {
            Some(planned) => (planned.object.clone(), Some(planned.display.clone())),
            None => {
                // The committed version record is the proof of the binding —
                // and the exact canonical display metadata a replay must
                // reproduce byte for byte.
                let record = crate::sync::remote::version_record(
                    ctx.remote,
                    ctx.workspace,
                    version_id,
                    ctx.cancel,
                )
                .await?;
                let object = ObjectRef {
                    key: record.object_key,
                    sha256: record.sha256,
                    size: record.size,
                    xet_file_id: record.xet_file_id.ok_or(RemoteError::InvalidResponse)?,
                };
                (object, Some(record.display))
            }
        };
        jobs.push(KeyJob {
            path,
            item_id: item.item_id,
            version_id,
            size,
            sha256,
            object,
            kind,
            operation: item.item_revision,
            display,
            prior_path: before_paths
                .live_location(item.item_id)
                .map(|(path, _)| path.as_str().to_owned()),
            ancestor_move: None,
        });
    }
    // Every file the batch moved keeps its content at its new ordinary key,
    // even when the move is carried by a parent directory operation alone and
    // the batch has no op of its own for the file. The moved set derives from
    // the live before/after paths — never from the op list alone — and stays
    // batch-scoped (a later batch's moves wait for their own commit).
    let mut before_by_item: BTreeMap<ItemId, (OrdinaryPath, ItemState)> = BTreeMap::new();
    for (path, state) in before_paths.iter() {
        if !state.deleted {
            before_by_item.insert(state.item_id, (path.clone(), state.clone()));
        }
    }
    for (item_id, (before_path, _)) in &before_by_item {
        if seen.contains(item_id) {
            continue;
        }
        let Some((after_path, item)) = final_by_item.get(item_id).cloned() else {
            continue;
        };
        if &after_path == before_path || item.kind != ItemKind::File {
            continue;
        }
        seen.insert(*item_id);
        // An adopted destination already holds exactly the item's content and
        // is never re-written.
        if overlay
            .adopted
            .get(&after_path)
            .is_some_and(|(size, sha256)| {
                Some(*size) == item.content_size && Some(*sha256) == item.content_sha256
            })
        {
            publication.unchanged += 1;
            continue;
        }
        let (Some(version_id), Some(size), Some(sha256)) = (
            item.content_version_id,
            item.content_size,
            item.content_sha256,
        ) else {
            continue;
        };
        let kind = if restore_items.contains(item_id) {
            TransitionKind::Restore
        } else {
            TransitionKind::Publish
        };
        let (object, display) = match versions.iter().find(|v| v.version_id == version_id) {
            Some(planned) => (planned.object.clone(), Some(planned.display.clone())),
            None => {
                let record = crate::sync::remote::version_record(
                    ctx.remote,
                    ctx.workspace,
                    version_id,
                    ctx.cancel,
                )
                .await?;
                let object = ObjectRef {
                    key: record.object_key,
                    sha256: record.sha256,
                    size: record.size,
                    xet_file_id: record.xet_file_id.ok_or(RemoteError::InvalidResponse)?,
                };
                (object, Some(record.display))
            }
        };
        let ancestor_move = ancestor_move_for_child(
            before_path,
            &after_path,
            batch_ops,
            &before_paths,
            &final_by_item,
        );
        jobs.push(KeyJob {
            path: after_path,
            item_id: *item_id,
            version_id,
            size,
            sha256,
            object,
            kind,
            operation: item.item_revision,
            display,
            prior_path: Some(before_path.as_str().to_owned()),
            ancestor_move,
        });
    }

    // 2. Publication ordering: every guarded create lands — its PUT outcome
    //    proving it — before any guarded replace is dispatched. A preserved
    //    conflict copy is proven at its key before its source is overwritten;
    //    if any create does not land, no replace dispatches at all, so both
    //    versions survive untouched into the next round (the copy create
    //    retries, the source keeps its bytes). The replaces' keys then block
    //    this commit exactly like any other unlanded write.
    //
    //    A job whose planning fails (a stale agreement, an unavailable copy
    //    key) is as unproven as a create that did not land: it initializes
    //    the barrier, so no source is ever replaced while a preserved copy
    //    could still be lost.
    let mut creates: Vec<KeyWrite> = Vec::new();
    let mut replaces: Vec<KeyWrite> = Vec::new();
    let mut unproven_creates = 0usize;
    for job in &jobs {
        let write = match plan_ordinary_key(ctx, job, None, overlay, &mut publication).await {
            Ok(Some(write)) => write,
            Ok(None) => continue,
            // A CAS race on the path's agreement record (or a stale agreement
            // binding) replans: the commit must not claim bytes that are not
            // at their key.
            Err(OrdinaryError::Stale) => {
                publication.drift += 1;
                publication.unlanded += 1;
                unproven_creates += 1;
                continue;
            }
            Err(error) if unavailable(&error) => {
                // The key cannot be published on this connection yet: the
                // commit must not claim bytes that are not at its key.
                publication.unlanded += 1;
                unproven_creates += 1;
                continue;
            }
            Err(error) if source_scoped(&error) => {
                publication.unlanded += 1;
                unproven_creates += 1;
                if publication.source_error.is_none() {
                    publication.source_error = Some(error);
                }
                continue;
            }
            Err(error) => return Err(error),
        };
        match &write.guard {
            OrdinaryGuard::Create => creates.push(write),
            OrdinaryGuard::Replace(_) => replaces.push(write),
        }
    }
    for write in creates {
        let before = publication.unlanded;
        match dispatch_ordinary_key(ctx, &write, captured, &mut publication).await {
            Ok(_) => {}
            // A CAS race on the path's agreement record replans; the write is
            // not dispatched and the commit stays blocked.
            Err(OrdinaryError::Stale) => publication.unlanded += 1,
            Err(error) if unavailable(&error) => publication.unlanded += 1,
            Err(error) if source_scoped(&error) => {
                publication.unlanded += 1;
                if publication.source_error.is_none() {
                    publication.source_error = Some(error);
                }
            }
            Err(error) => return Err(error),
        }
        if publication.unlanded > before {
            unproven_creates += 1;
        }
    }
    if unproven_creates > 0 {
        // A conflict copy (or any other create) is not proven at its key:
        // never replace a source whose preserved copy could still be lost.
        publication.unlanded += replaces.len();
    } else {
        for write in replaces {
            match dispatch_ordinary_key(ctx, &write, captured, &mut publication).await {
                Ok(_) => {}
                // A CAS race on the path's agreement record replans; the write
                // is not dispatched and the commit stays blocked.
                Err(OrdinaryError::Stale) => publication.unlanded += 1,
                Err(error) if unavailable(&error) => publication.unlanded += 1,
                Err(error) if source_scoped(&error) => {
                    publication.unlanded += 1;
                    if publication.source_error.is_none() {
                        publication.source_error = Some(error);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    // 3. Every managed path the batch leaves gets its exact manual action
    //    (the service cannot guard a delete or an old-name removal).
    //    Cleanup covers exactly the files live before this batch and removed
    //    by it: an already-deleted file is never a batch cleanup target, and
    //    catalog-only directories are implicit structure on the Hub that
    //    never leave through an ordinary key.
    for (path, state) in before_paths.iter() {
        if state.kind != ItemKind::File || state.deleted {
            continue;
        }
        if final_paths.get(path).is_some_and(|state| !state.deleted) {
            continue;
        }
        let destination_is_quarantined = final_by_item
            .get(&state.item_id)
            .is_some_and(|(destination, _)| path_is_quarantined(destination, &overlay.quarantined));
        if path_is_quarantined(path, &overlay.quarantined) || destination_is_quarantined {
            // Do not install or reprove a removal while either endpoint is
            // under a known collision. HEAD stays blocked until collection
            // can reconcile the component without risking either version.
            publication.drift += 1;
            publication.cleanup_unlanded += 1;
            continue;
        }
        if !final_by_item.contains_key(&state.item_id)
            && overlay
                .ops
                .iter()
                .any(|op| op.record.deleted && op.record.item_id == state.item_id)
        {
            // This pass already established the final Hub-side deletion; the
            // key is observed absent and settlement follows the commit. A
            // local move can instead keep that identity live at a new name:
            // its cleanup still must re-prove the final destination bytes.
            continue;
        }
        match cleanup_path(ctx, path, state, &final_by_item, &mut publication).await {
            Ok(()) => {}
            // A CAS race on the path's agreement record replans; the cleanup
            // instruction is re-decided next round. Until an exact pending or
            // settled obligation exists, HEAD must not leave this path.
            Err(OrdinaryError::Stale) => {
                publication.drift += 1;
                publication.cleanup_unlanded += 1;
            }
            Err(error) if unavailable(&error) => {
                publication.drift += 1;
                publication.cleanup_unlanded += 1;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(publication)
}

/// The bounded stored markers of the two manual removal transitions. A stored
/// action never embeds a path: the exact instruction is rendered from the
/// record's structured path and desired state (see [`manual_instruction`]), so
/// any valid long Unicode path survives intact and no path ever overflows the
/// record's action bound.
pub(crate) const MANUAL_DELETE_PATH: &str = "manual Hub deletion of this exact path is requested";
pub(crate) const MANUAL_REMOVE_OLD_NAME: &str =
    "manual Hub removal of this renamed source is requested";

/// The exact manual removal instruction of one agreement record, rendered
/// from its structured path and desired state — never from stored prose, so a
/// valid long Unicode path renders in full. `None` when the record carries no
/// manual action.
pub(crate) fn manual_instruction(
    record: &hfdrive_core::path_agreement::PathAgreement,
) -> Option<String> {
    let pending = record.pending.as_ref()?;
    pending.manual_action.as_ref()?;
    Some(match &pending.desired {
        DesiredState::RenameCleanup { destination } => format!(
            "Remove {} in the Hub: its content is already safe at {}.",
            record.path, destination
        ),
        DesiredState::Deleted => format!(
            "Delete {} in the Hub: HFDrive cannot guard a remote deletion, so its bytes stay until you remove them.",
            record.path
        ),
        // Automatic content work has no destructive manual action. Legacy or
        // malformed markers are rejected by the core decoder; never render
        // one as a request to delete the user's bytes.
        DesiredState::Content { .. } => return None,
    })
}

/// Records the exact cleanup transition of one ordinary path leaving the
/// namespace. The ordinary bytes are never touched here.
async fn cleanup_path<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    state: &ItemState,
    final_by_item: &BTreeMap<ItemId, (OrdinaryPath, ItemState)>,
    publication: &mut OrdinaryPublication,
) -> Result<(), OrdinaryError> {
    let destination = final_by_item.get(&state.item_id).cloned();
    // The stored manual action is a bounded marker, never rendered prose:
    // the exact instruction is rendered from the record's structured path and
    // desired state at status time, so a valid long Unicode path can never
    // overflow the record's action bound (and is never truncated away).
    let (kind, desired, action) = match &destination {
        Some((destination, _)) if destination != path => (
            TransitionKind::RenameCleanup,
            DesiredState::RenameCleanup {
                destination: destination.clone(),
            },
            MANUAL_REMOVE_OLD_NAME,
        ),
        _ => (
            TransitionKind::Delete,
            DesiredState::Deleted,
            MANUAL_DELETE_PATH,
        ),
    };
    // The decision is made against one loaded agreement state: the record
    // installation below binds to exactly that revision.
    let decided = ordinary_agreement::load(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        ctx.cancel,
    )
    .await?;
    if decided
        .as_ref()
        .and_then(|work| work.record.pending.as_ref())
        .is_some_and(|pending| {
            matches!(
                pending.kind,
                TransitionKind::Delete | TransitionKind::RenameCleanup
            )
        })
    {
        // Reproof is fallible. Hide this device's status-visible instruction
        // before either object request; only a complete positive proof below
        // may restore it. The shared recovery record is not changed here.
        ordinary_agreement::mirror_manual_action(
            ctx.state,
            ctx.connection,
            path,
            decided.as_ref().expect("a pending record has work"),
            None,
        )
        .await?;
    }
    let already_installed = decided.as_ref().is_some_and(|work| {
        if work.etag.is_none() {
            return false;
        }
        let Some(pending) = work.record.pending.as_ref() else {
            return false;
        };
        let source_matches = pending.evidence.destination.as_ref().is_some_and(|proof| {
            Some(proof.size) == state.content_size && Some(proof.sha256) == state.content_sha256
        });
        let destination_matches = match (&kind, &destination) {
            (TransitionKind::RenameCleanup, Some((_, final_state))) => {
                pending.evidence.candidate.as_ref().is_some_and(|proof| {
                    proof.upload_id.is_none()
                        && Some(proof.size) == final_state.content_size
                        && Some(proof.sha256) == final_state.content_sha256
                })
            }
            (TransitionKind::Delete, _) => true,
            _ => false,
        };
        pending.kind == kind && pending.desired == desired && source_matches && destination_matches
    });
    // A peer's content transition must be preserved before any cleanup
    // reproof or installation. An exact already-installed cleanup is not a
    // peer content write: it still undergoes both final object proofs below.
    // Nor is the evidence-free Delete installed by this round's direct
    // absence observation: it has no peer write or staging to preserve. Let
    // the rename destination and source proofs below decide whether HEAD may
    // advance, instead of rejecting that observation as a foreign operation.
    let observed_absence_delete = decided
        .as_ref()
        .and_then(|work| work.record.pending.as_ref())
        .is_some_and(ordinary_agreement::observed_absence_delete);
    if !already_installed && !observed_absence_delete && peer_in_flight(decided.as_ref()) {
        return Err(OrdinaryError::Stale);
    }
    // A rename has no safe cleanup exit — including an already-installed
    // obligation or an absent old source — until its final destination's
    // actual bytes verify. Otherwise HEAD could commit a catalog naming
    // content that an external replacement has already displaced.
    let destination_proof =
        if let (TransitionKind::RenameCleanup, Some((destination, final_state))) =
            (&kind, &destination)
        {
            let (Some(final_size), Some(final_sha256)) =
                (final_state.content_size, final_state.content_sha256)
            else {
                publication.drift += 1;
                publication.cleanup_unlanded += 1;
                return Ok(());
            };
            if !matches!(
                verify_destination(ctx, destination, final_size, &final_sha256).await?,
                DestinationCheck::Matched(_)
            ) {
                publication.drift += 1;
                publication.cleanup_unlanded += 1;
                return Ok(());
            }
            Some(CandidateEvidence {
                size: final_size,
                sha256: final_sha256,
                upload_id: None,
            })
        } else {
            None
        };
    // A moved file's new name must already hold the item's exact final bytes —
    // proved by the destination's actual content — before the user is ever
    // asked to remove the old name. A populated directory-only rename
    // publishes its moved files first; a blocked destination never reaches
    // this request.
    let Some(object) = ctx.remote.observe_ordinary(path, ctx.cancel).await? else {
        // Already gone; settle after the commit confirms the catalog side.
        return Ok(());
    };
    // The old name must still hold the item's exact bytes before its removal
    // is requested; changed bytes are new content and are preserved. The
    // recorded evidence is the GET that proved the digest, not the earlier
    // HEAD.
    let (Some(size), Some(sha256)) = (state.content_size, state.content_sha256) else {
        publication.drift += 1;
        return Ok(());
    };
    let proved = if object.size == size {
        match verify_destination(ctx, path, size, &sha256).await? {
            DestinationCheck::Matched(matched) => Some(matched),
            DestinationCheck::Different(_) | DestinationCheck::Absent => None,
        }
    } else {
        None
    };
    let Some(proved) = proved else {
        // The old name holds different bytes. Never ask the user to remove
        // content that is not the one this transition superseded; the next
        // pass adopts it as ordinary content.
        publication.drift += 1;
        return Ok(());
    };
    if already_installed {
        // Another device may have installed exactly this obligation before
        // pausing. Its pending record is already the durable retry evidence;
        // neither another CAS nor a HEAD-blocking Stale is needed. Both the
        // source and rename destination have now positively revalidated the
        // locally suppressed instruction as well.
        ordinary_agreement::mirror_manual_action(
            ctx.state,
            ctx.connection,
            path,
            decided.as_ref().expect("an installed obligation has work"),
            Some(action.to_owned()),
        )
        .await?;
        publication.manual += 1;
        return Ok(());
    }
    // For rename cleanup the candidate is the intended **final destination**
    // content (which may differ from the old name after a rename+edit), proved
    // above before every exit. It is shared recovery evidence, so later passes
    // and read-only devices revalidate exactly this digest.
    ordinary_agreement::record_pending(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        decided.as_ref(),
        state.item_id,
        kind,
        desired,
        TransitionEvidence {
            candidate: destination_proof,
            destination: Some(ordinary_agreement::destination(&proved, sha256)),
        },
        Some(action.to_owned()),
        None,
        None,
        ctx.cancel,
    )
    .await?;
    publication.manual += 1;
    publication.drift += 1;
    Ok(())
}

/// The destination guard one ordinary write is planned against, plus the
/// destination evidence recorded with its transition.
///
/// Replacement authority is frozen **before** publication: a replace is
/// authorized only by the guard captured while planning or by the guard
/// evidence of the exact transition this write resumes — and a transition is
/// resumed only when it is **this device's own observed operation** (bound
/// through this device's staging evidence, never another device's transition
/// matched by kind and bytes alone). A freshly loaded agreement never
/// authorizes one — at write time it may name another device's intervening
/// Hub upload, which this write must not overwrite. With neither the write is
/// a conditional create: a key that appeared meanwhile fails the guard, the
/// commit is blocked and the next plan preserves both versions. There is
/// never an unconditional write.
///
/// The recorded evidence is exactly the guard this write dispatches — never
/// an older one — so a resumed attempt re-dispatches the guard its operation
/// dispatched and nothing else.
fn planned_write_guard(
    captured: Option<&Option<DestinationEvidence>>,
    previous: Option<&AgreementWork>,
    kind: TransitionKind,
    desired: &DesiredState,
) -> Result<(OrdinaryGuard, Option<DestinationEvidence>), OrdinaryError> {
    let preserved = ordinary_agreement::resumed(previous, kind, desired)
        .and_then(|pending| pending.evidence.destination.clone());
    let replace = |destination: &DestinationEvidence| -> Result<OrdinaryGuard, OrdinaryError> {
        Ok(OrdinaryGuard::Replace(
            hfdrive_publication::OpaqueEtag::new(destination.validator.clone())
                .map_err(|_| OrdinaryError::Format)?,
        ))
    };
    match captured {
        // The dispatched guard is the planning capture; the recorded
        // evidence names exactly that guard — never a preserved older one.
        Some(Some(destination)) => Ok((replace(destination)?, Some(destination.clone()))),
        // Expected absence captured at planning time: the dispatched guard is
        // a create, so no earlier guard is ever recorded as this write's.
        Some(None) => Ok((OrdinaryGuard::Create, None)),
        None => match preserved {
            // The exact resumed transition carries its own frozen guard
            // evidence: the interrupted write resumes under the same guard
            // its operation dispatched, instead of re-observing the
            // destination.
            Some(destination) => Ok((replace(&destination)?, Some(destination))),
            // No frozen authority at all: create-only, never replace.
            None => Ok((OrdinaryGuard::Create, None)),
        },
    }
}

/// One batch file whose final content must be at its ordinary key.
struct KeyJob {
    path: OrdinaryPath,
    item_id: ItemId,
    version_id: VersionId,
    size: u64,
    sha256: Sha256Digest,
    object: ObjectRef,
    kind: TransitionKind,
    /// The exact catalog operation identity this content mutation carries in
    /// the plan: persisted with the transition so a replay re-emits the very
    /// same record.
    operation: OperationId,
    /// The canonical display metadata of this content version's immutable
    /// record: persisted with the transition so a replay re-emits the exact
    /// same bytes and passes the immutable-record conflict check.
    display: Option<DisplayMetadata>,
    /// The exact path the item occupied before this batch's mutation (its
    /// pre-mutation location): persisted so a replay can tell this
    /// transition's own location change from a peer's committed move.
    prior_path: Option<String>,
    /// The directory operation that solely carried this file's location when
    /// the file has no mutation of its own in the batch.
    ancestor_move: Option<AncestorMoveEvidence>,
}

/// One ordinary key write decided against its frozen guard: the plan's final
/// content, its write source, and exactly the guard this write dispatches.
struct KeyWrite {
    path: OrdinaryPath,
    item_id: ItemId,
    version_id: VersionId,
    size: u64,
    sha256: Sha256Digest,
    object: ObjectRef,
    kind: TransitionKind,
    operation: OperationId,
    display: Option<DisplayMetadata>,
    prior_path: Option<String>,
    ancestor_move: Option<AncestorMoveEvidence>,
    guard: OrdinaryGuard,
    evidence: Option<DestinationEvidence>,
    /// The agreement this write's decision was made against: the pending
    /// record installation binds to exactly that revision, and its staged
    /// work is this device's reusable write source.
    previous: Option<AgreementWork>,
}

/// Decides what one ordinary key needs. Creates are `If-None-Match: *`,
/// replacements are `If-Match` on exactly the planning-captured strong
/// validator; unchanged keys keep their exact bytes and validators and are
/// never re-PUT (returns `None`). A guard mismatch leaves both versions
/// untouched and blocks the commit so the next plan preserves both.
#[allow(clippy::too_many_arguments)]
async fn plan_ordinary_key<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    job: &KeyJob,
    decided: Option<&AgreementWork>,
    overlay: &OrdinaryOverlay,
    publication: &mut OrdinaryPublication,
) -> Result<Option<KeyWrite>, OrdinaryError> {
    let KeyJob {
        path,
        item_id,
        version_id,
        size,
        sha256,
        object,
        kind,
        operation,
        display,
        prior_path,
        ancestor_move,
    } = job;
    // A collected collision blocks the exact key and every descendant, even
    // one absent from both inventories. A stale agreement binding likewise
    // waits for a refreshed round instead of acting on old authority.
    if path_is_quarantined(path, &overlay.quarantined) || overlay.replan.contains(path) {
        return Err(OrdinaryError::Stale);
    }
    let current = ordinary_agreement::load(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        ctx.cancel,
    )
    .await?;
    let previous = match decided {
        Some(decided) => {
            // A repair's destination guard and its agreement CAS authorize
            // different facts. The guard proves which ordinary bytes may be
            // replaced; only the original agreement revision authorizes
            // installing this repair's pending record. If a peer advanced the
            // agreement after collection, replan instead of installing over
            // the freshly loaded peer record — even when a same-representation
            // destination ETag would still accept the old write guard.
            if current
                .as_ref()
                .is_none_or(|current| current.record != decided.record)
            {
                return Err(OrdinaryError::Stale);
            }
            Some(decided.clone())
        }
        None => current,
    };

    // Unchanged: the agreed content is exactly the final content and the key
    // still carries its agreed validator. No write, no new validator.
    if let Some(work) = &previous
        && let AgreedState::Present(agreed) = &work.record.agreed
        && agreed.size == *size
        && agreed.sha256 == *sha256
        && let Some(observed) = ctx.remote.observe_ordinary(path, ctx.cancel).await?
        && observed.validator == agreed.validator
        && observed.size == agreed.size
    {
        // Equal bytes under another catalog identity: the old agreement is
        // advanced to the new binding through a no-PUT transition (the key
        // already holds the bytes), so subsequent collection and edits stop
        // repeatedly rejecting the old agreement instead of replanning
        // forever. A peer's in-flight transition is never superseded by this
        // bookkeeping: the advancement waits for it to resolve.
        let binds = agreed.item_id == *item_id && agreed.version_id == *version_id;
        if !binds && !peer_in_flight(previous.as_ref()) {
            record_publish_pending(
                ctx,
                path,
                previous.as_ref(),
                *item_id,
                *version_id,
                *operation,
                display.clone(),
                prior_path.clone(),
                ancestor_move.clone(),
                *size,
                *sha256,
                *kind,
                Some(ordinary_agreement::destination(&observed, *sha256)),
                Some(observed.validator.clone()),
                Some(object),
            )
            .await?;
        }
        publication.unchanged += 1;
        return Ok(None);
    }

    let check = verify_destination(ctx, path, *size, sha256).await?;
    match check {
        DestinationCheck::Matched(matched) => {
            // The Hub reached the final content without any PUT from us: no
            // write. The recorded evidence and the result validator are the
            // verified result — the actual matched object's validator from the
            // GET that proved the digest — never the dispatched guard (which
            // may name an expected absence or a stale validator). Settlement
            // against anything else would re-import the settled bytes on the
            // next collection. A peer's in-flight transition is never
            // superseded by this bookkeeping either.
            publication.unchanged += 1;
            if !peer_in_flight(previous.as_ref()) {
                record_publish_pending(
                    ctx,
                    path,
                    previous.as_ref(),
                    *item_id,
                    *version_id,
                    *operation,
                    display.clone(),
                    prior_path.clone(),
                    ancestor_move.clone(),
                    *size,
                    *sha256,
                    *kind,
                    Some(ordinary_agreement::destination(&matched, *sha256)),
                    Some(matched.validator.clone()),
                    Some(object),
                )
                .await?;
            }
            Ok(None)
        }
        DestinationCheck::Different(_) | DestinationCheck::Absent => {
            // The write is authorized only by the destination state captured
            // while planning or frozen into the exact resumed transition —
            // never by this fresh check's ETag and never by a freshly loaded
            // agreement. The capture itself was only taken for an agreement
            // bound to the round's catalog (see `agreement_binds_committed`).
            let (guard, evidence) = planned_write_guard(
                overlay.guards.get(path),
                previous.as_ref(),
                *kind,
                &DesiredState::Content {
                    size: *size,
                    sha256: *sha256,
                },
            )?;
            Ok(Some(KeyWrite {
                path: path.clone(),
                item_id: *item_id,
                version_id: *version_id,
                size: *size,
                sha256: *sha256,
                object: object.clone(),
                kind: *kind,
                operation: *operation,
                display: display.clone(),
                prior_path: prior_path.clone(),
                ancestor_move: ancestor_move.clone(),
                guard,
                evidence,
                previous,
            }))
        }
    }
}

/// Dispatches one planned ordinary key write. The pending transition (with
/// its durable operation identity and exactly the guard this write dispatches)
/// is recorded before the write effect; the result validator stays empty
/// until a successful PUT or a digest-proving GET sets it — a dispatched
/// guard never proves the desired digest.
///
/// A guarded **create** never installs this transition over a peer's in-flight
/// transition: the create can only fill an absence or lose its guard, and the
/// peer's recovery record — its durable identity and evidence — must stay
/// intact whatever the outcome (a create PUT that later gets 412 included).
/// The guarded create still dispatches; its landed bytes are reconciled by the
/// ordinary collection like any unrecorded key state.
#[allow(clippy::too_many_arguments)]
async fn dispatch_ordinary_key<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    write: &KeyWrite,
    captured: &BTreeMap<UploadId, StableSnapshot>,
    publication: &mut OrdinaryPublication,
) -> Result<Option<AgreementWork>, OrdinaryError> {
    let KeyWrite {
        path,
        item_id,
        version_id,
        size,
        sha256,
        object,
        kind,
        operation,
        display,
        prior_path,
        ancestor_move,
        guard,
        evidence,
        previous,
    } = write;
    // A replacement authorized by an earlier capture must defer when the
    // freshly loaded record now names a peer's transition. Unlike a create,
    // its PUT could overwrite the peer's destination state (or fail with a
    // misleading 412); leave both the peer record and ordinary bytes intact.
    if matches!(guard, OrdinaryGuard::Replace(_)) && peer_in_flight(previous.as_ref()) {
        return Err(OrdinaryError::Stale);
    }
    let preserve_peer = matches!(guard, OrdinaryGuard::Create) && peer_in_flight(previous.as_ref());
    let installed = if preserve_peer {
        None
    } else {
        Some(
            record_publish_pending(
                ctx,
                path,
                previous.as_ref(),
                *item_id,
                *version_id,
                *operation,
                display.clone(),
                prior_path.clone(),
                ancestor_move.clone(),
                *size,
                *sha256,
                *kind,
                evidence.clone(),
                None,
                Some(object),
            )
            .await?,
        )
    };
    let staging = match &installed {
        Some(work) => work.staging.clone().ok_or(OrdinaryError::Format)?,
        None => {
            let mut staging = ordinary_agreement::staging(
                OperationId::new(),
                object.key.upload_id(),
                *version_id,
            );
            staging.object = Some(object.clone());
            staging
        }
    };
    // Source bytes: the direct stable snapshot of this item's capture when it
    // is still staged, otherwise the retained payload staged from its
    // ObjectRef. Reusable staged work is durable before the write is
    // dispatched, so an interrupted write resumes the same staged source
    // instead of re-staging it.
    let (snapshot, staged) = source_snapshot(ctx, captured, &staging, object).await?;
    let work = match &installed {
        Some(work) if staged != staging => {
            Some(persist_write_staging(ctx, path, work, &staging, &staged).await?)
        }
        Some(work) => Some(work.clone()),
        None => None,
    };
    // A staged source no record owns (the preserved-peer create) retires with
    // this attempt: the write consumed it and no transition will resume it.
    let unowned_snapshot = match &work {
        None if staged.snapshot_id != staging.snapshot_id => staged.snapshot_id,
        _ => None,
    };
    let outcome = async {
        match ctx
            .remote
            .write_ordinary(path, guard.clone(), &snapshot, ctx.cancel)
            .await?
        {
            OrdinaryWriteOutcome::Committed(written) => {
                publication.written += 1;
                // A successful PUT proves its own bytes landed: its answer is
                // the result validator.
                match &work {
                    Some(work) => remember_validator(ctx, path, work, &staged, &written).await,
                    None => Ok(()),
                }
            }
            OrdinaryWriteOutcome::PreconditionFailed => {
                // The destination changed underneath the guard. Both versions
                // survive — the destination bytes are untouched and ours stays
                // retained; the next round's planner preserves both. The commit
                // is blocked: the catalog must not claim bytes that are not at
                // their key.
                publication.conflicts.push(OrdinaryConflict {
                    key: path.as_str().to_owned(),
                    kind: OrdinaryConflictKind::CaseCollision {
                        with:
                            "the guarded ordinary write lost its race; both versions are preserved"
                                .to_owned(),
                    },
                });
                publication.unlanded += 1;
                Ok(())
            }
            OrdinaryWriteOutcome::Ambiguous => {
                // The write may or may not have landed: settle the unknown by the
                // destination's actual bytes. There is never an unguarded retry.
                match verify_destination(ctx, path, *size, sha256).await? {
                    DestinationCheck::Matched(object) => {
                        publication.written += 1;
                        match &work {
                            Some(work) => {
                                remember_validator(ctx, path, work, &staged, &object).await
                            }
                            None => Ok(()),
                        }
                    }
                    _ => {
                        publication.unlanded += 1;
                        Ok(())
                    }
                }
            }
        }
    }
    .await;
    if let Some(snapshot_id) = unowned_snapshot {
        ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id).await;
    }
    outcome?;
    // The exact revision this write installed travels with its result: a
    // settlement later proves against it and never against a peer's newer
    // record.
    Ok(installed)
}

/// Persists the exact write source before dispatch. If the agreement mirror
/// moved after the retained source became `Ready`, the new snapshot was never
/// owned by that transition and is released with its live occupancy.
async fn persist_write_staging<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    previous: &StagingEvidence,
    staged: &StagingEvidence,
) -> Result<AgreementWork, OrdinaryError> {
    match ordinary_agreement::record_staging(ctx.state, ctx.connection, path, work, staged).await {
        Ok(work) => Ok(work),
        Err(error) => {
            if staged.snapshot_id != previous.snapshot_id
                && let Some(snapshot_id) = staged.snapshot_id
            {
                ordinary_agreement::retire_staged_snapshot(ctx.state, ctx.connection, snapshot_id)
                    .await;
            }
            Err(error)
        }
    }
}

async fn remember_validator<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    staging: &StagingEvidence,
    written: &OrdinaryObject,
) -> Result<(), OrdinaryError> {
    let mut staging = staging.clone();
    staging.validator = Some(written.validator.clone());
    // The PUT (or its digest-proving recovery GET) makes the ordinary key the
    // proven source of these bytes. Keep the retained object, operation and
    // validator evidence for replay, but release the staged copy now rather
    // than letting one finished batch member consume the next member's budget.
    staging.snapshot_id = None;
    ordinary_agreement::record_staging(ctx.state, ctx.connection, path, work, &staging).await?;
    Ok(())
}

/// The resolution state of this device's own dispatched ordinary-key write.
#[derive(Clone, Copy)]
enum OwnWrite {
    /// The publication is still resolving: the write stays bound to its
    /// operation's outcome and is never re-imported or re-emitted.
    Unresolved,
    /// The row settled (completion retains its object binding): the write's
    /// own operation has conclusively resolved, so the committed catalog
    /// decides what the key must hold.
    Resolved,
}

/// The disposition of the observed key bytes that are exactly this device's
/// own dispatched ordinary-key write (its staged object matches the bytes and
/// its operation row still binds them). `None` means the bytes are not that
/// write — a key carrying different bytes is a genuinely peer-written object
/// and imports normally. A write whose content the committed catalog carries
/// settles before this proof is consulted.
async fn own_dispatched_write<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    work: &AgreementWork,
    size: u64,
    sha256: &Sha256Digest,
) -> Result<Option<OwnWrite>, OrdinaryError> {
    let Some(staging) = work.staging.as_ref() else {
        return Ok(None);
    };
    let Some(object) = staging.object.as_ref() else {
        return Ok(None);
    };
    if object.size != size || object.sha256 != *sha256 {
        return Ok(None);
    }
    let Some(catalog_operation) = staging.catalog_operation else {
        return Ok(None);
    };
    let Ok(operation) = OperationId::from_uuid(catalog_operation) else {
        return Ok(None);
    };
    let row = ctx.state.outbox_entry(ctx.connection, operation).await?;
    Ok(row
        .filter(|row| {
            row.object_ref
                .as_ref()
                .is_some_and(|bound| bound.size == size && bound.sha256 == *sha256)
        })
        .map(|row| {
            if row.state == hfdrive_state::OutboxState::Complete {
                OwnWrite::Resolved
            } else {
                OwnWrite::Unresolved
            }
        }))
}

/// Replaces this device's proven dead write at the key with the settled
/// committed content — guarded by the exact validator that proved the dead
/// bytes, so a peer's intervening write is never overwritten — then verifies
/// the destination and settles the agreement onto the settled record. The
/// dead write's own payload stays retained history; nothing is deleted.
#[allow(clippy::too_many_arguments)]
async fn repair_superseded_write<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    work: &AgreementWork,
    state: &ItemState,
    proven: &OrdinaryObject,
    proven_sha256: &Sha256Digest,
    overlay: &mut OrdinaryOverlay,
) -> Result<(), OrdinaryError> {
    let (Some(version_id), Some(size), Some(sha256)) = (
        state.content_version_id,
        state.content_size,
        state.content_sha256,
    ) else {
        overlay.drift += 1;
        return Ok(());
    };
    let record =
        crate::sync::remote::version_record(ctx.remote, ctx.workspace, version_id, ctx.cancel)
            .await?;
    let object = ObjectRef {
        key: record.object_key,
        sha256: record.sha256,
        size: record.size,
        xet_file_id: record.xet_file_id.ok_or(RemoteError::InvalidResponse)?,
    };
    // The guard captured while this pass proved the dead bytes authorizes
    // exactly this replacement.
    overlay.guards.insert(
        path.clone(),
        Some(ordinary_agreement::destination(proven, *proven_sha256)),
    );
    let job = KeyJob {
        path: path.clone(),
        item_id: state.item_id,
        version_id,
        size,
        sha256,
        object,
        kind: TransitionKind::Publish,
        operation: state.item_revision,
        display: Some(record.display),
        prior_path: None,
        ancestor_move: None,
    };
    let mut publication = OrdinaryPublication::default();
    let installed = match plan_ordinary_key(ctx, &job, Some(work), overlay, &mut publication).await
    {
        Ok(Some(write)) => {
            dispatch_ordinary_key(ctx, &write, &BTreeMap::new(), &mut publication).await?
        }
        // The key already holds exactly the settled content: nothing to write.
        Ok(None) => None,
        // A stale agreement binding (or a lost guard race) replans: both
        // versions stay untouched and the next pass re-proves.
        Err(OrdinaryError::Stale) => {
            overlay.drift += 1;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    // Verify the destination and settle: the digest-proving GET is the same
    // settlement proof the adoption path uses. The settlement carries the
    // exact revision this repair installed — if a peer installed newer
    // pending work between the write and this proof, the CAS refuses (never
    // erasing the peer's transition) and the path defers to a later pass.
    match verify_destination(ctx, path, size, &sha256).await? {
        DestinationCheck::Matched(matched) => {
            overlay.guards.insert(
                path.clone(),
                Some(ordinary_agreement::destination(&matched, sha256)),
            );
            let Some(installed) = installed else {
                overlay.drift += 1;
                return Ok(());
            };
            match settle_adopted(
                ctx,
                path,
                &installed,
                state,
                size,
                sha256,
                &matched.validator,
            )
            .await
            {
                Ok(()) => {}
                Err(OrdinaryError::Stale) => overlay.drift += 1,
                Err(error) => return Err(error),
            }
        }
        _ => overlay.drift += 1,
    }
    Ok(())
}

/// Records the durable pending transition of one ordinary key publication.
/// The recorded destination evidence is exactly the guard this write
/// dispatches (or the verified result when no write is dispatched), so a
/// resumed attempt re-dispatches the guard its operation dispatched and
/// nothing older. The staged result validator is set **only** from a
/// successful PUT or a digest-proving GET — never from a guard, which after
/// an unlanded same-size replacement proves nothing about the desired digest.
///
/// The exact catalog identity, retained object and canonical display
/// timestamp of this transition's catalog mutation are persisted with it, so
/// a verified publication whose `HEAD` race was lost recovers its exact
/// mutation from this durable evidence. Reusable staged work of the same
/// content source is carried forward while the transition stays pending: the
/// staged snapshot and retained object of this device's own transitions
/// survive across attempts instead of being re-materialized (and re-staged)
/// on every pass.
#[allow(clippy::too_many_arguments)]
async fn record_publish_pending<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    path: &OrdinaryPath,
    decided: Option<&AgreementWork>,
    item_id: ItemId,
    version_id: VersionId,
    operation: OperationId,
    display: Option<DisplayMetadata>,
    prior_path: Option<String>,
    ancestor_move: Option<AncestorMoveEvidence>,
    size: u64,
    sha256: Sha256Digest,
    kind: TransitionKind,
    destination: Option<DestinationEvidence>,
    result_validator: Option<String>,
    object: Option<&ObjectRef>,
) -> Result<AgreementWork, OrdinaryError> {
    let upload_id = object.map(|object| object.key.upload_id());
    let mut evidence = TransitionEvidence {
        candidate: None,
        destination,
    };
    let mut staging = match decided
        .and_then(|work| work.staging.as_ref())
        .and_then(|staging| {
            [Some(staging), staging.pre_cas_replacement.as_deref()]
                .into_iter()
                .flatten()
                .find(|staging| {
                    UploadId::from_uuid(staging.upload_id).ok() == upload_id
                        || staging
                            .object
                            .as_ref()
                            .is_some_and(|object| object.size == size && object.sha256 == sha256)
                })
        }) {
        Some(staging) => staging.clone(),
        None => ordinary_agreement::staging(
            OperationId::new(),
            upload_id.unwrap_or_default(),
            version_id,
        ),
    };
    if let Some(object) = object {
        evidence.candidate = Some(ordinary_agreement::candidate(
            size,
            sha256,
            object.key.upload_id(),
        ));
        staging.upload_id = *object.key.upload_id().as_uuid();
        // The retained payload is durable recovery evidence: a verified
        // publication without a catalog entry re-emits its exact mutation
        // from it.
        staging.object = Some(object.clone());
    }
    staging.version_id = *version_id.as_uuid();
    staging.item_id = Some(*item_id.as_uuid());
    staging.catalog_operation = Some(*operation.as_uuid());
    if let Some(display) = display {
        staging.display_time = Some(display.modified_at);
        staging.display_name = Some(display.name);
    }
    // The item's pre-mutation location is the replay's evidence for telling
    // this transition's own location change from a peer's committed move. A
    // resumed transition keeps the location its original dispatch saw.
    if staging.prior_path.is_none() {
        staging.prior_path = prior_path;
    }
    staging.ancestor_move = ancestor_move;
    let destination_proven = result_validator.is_some();
    staging.validator = result_validator;
    if destination_proven {
        // A digest-proving GET is the same source-release boundary as a
        // successful PUT. This also covers a lost response recovered while
        // planning a later batch: its proven staged copy must not consume the
        // next member's one-file budget while object/operation evidence stays.
        staging.snapshot_id = None;
    }
    ordinary_agreement::record_pending(
        ctx.state,
        ctx.remote,
        ctx.connection,
        &ctx.binding,
        path,
        decided,
        item_id,
        kind,
        DesiredState::Content { size, sha256 },
        evidence,
        None,
        Some(staging),
        None,
        ctx.cancel,
    )
    .await
}

/// The stable snapshot one ordinary write streams from: the item's direct
/// capture when it is still staged, otherwise its retained payload
/// materialized into durable staging. The returned staging evidence names the
/// snapshot actually used, so it is persisted before the write dispatches.
async fn source_snapshot<R: RemoteOps>(
    ctx: &OrdinaryContext<'_, R>,
    captured: &BTreeMap<UploadId, StableSnapshot>,
    staging: &StagingEvidence,
    object: &ObjectRef,
) -> Result<(StableSnapshot, StagingEvidence), OrdinaryError> {
    let upload_id = UploadId::from_uuid(staging.upload_id).expect("a UUID is never nil");
    if let Some(snapshot) = captured.get(&upload_id)
        && snapshot.size == object.size
        && snapshot.sha256 == object.sha256
        && staged_file_verifies(&snapshot.path, snapshot.size, &snapshot.sha256)
    {
        return Ok((snapshot.clone(), staging.clone()));
    }
    let mut evidence = staging.clone();
    let snapshot = stage_retained(ctx, object, &mut evidence).await?;
    Ok((snapshot, evidence))
}

#[cfg(test)]
mod tests {
    //! Focused in-memory coverage of the ordinary sync engine: populated
    //! adoption with unchanged ordinary validators, both sync directions,
    //! zero bytes and special paths, edits/renames/deletes, two devices,
    //! listing gaps versus direct deletions, lost responses, manual cleanup
    //! suppression, empty folders and `.empty`, last-child removal and
    //! historical restore — plus one regression per release review fix.
    //! Every test also asserts the standing invariants: every non-user key is
    //! under `.hfdrive/` and no unguarded user write exists (the fake has no
    //! unguarded method to call and logs every guard it enforced).

    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use hfdrive_core::ids::CommitId;
    use hfdrive_core::reconcile::ReconcileMode;
    use hfdrive_core::storage::{ByteRange, PayloadKey, XetFileId};
    use hfdrive_hf::{CasCommitCheckpoint, IngestionCheckpoint, RangeCache};
    use hfdrive_publication::ancestry::AncestryCursor;
    use hfdrive_publication::coordinator::{
        InitOutcome, PublicationCandidate, PublishResult, UncertainResolution,
    };
    use hfdrive_publication::transport::OrdinaryObservation;
    use hfdrive_publication::{MetadataRecord, OpaqueEtag, PublicationError};

    use crate::sync::ordinary_remote::{OrdinaryListing, SyncRecord};
    use crate::sync::remote::{RangeSource, RemoteHead};
    use crate::sync::test_support::{TestConnection, connection_fixture};

    // -----------------------------------------------------------------------
    // The deterministic in-memory ordinary bucket
    // -----------------------------------------------------------------------

    struct Blob {
        bytes: Vec<u8>,
        etag: String,
        modified: Option<String>,
        // The native content identity (Xet id) the service reports for these
        // bytes: the fixture derives it from the content, so identical bytes
        // always carry the same identity and changed bytes never do.
        content_id: Option<String>,
    }

    #[derive(Default)]
    struct Bucket {
        objects: Mutex<BTreeMap<String, Blob>>,
        directories: Mutex<BTreeSet<String>>,
        records: Mutex<BTreeMap<String, (Bytes, String)>>,
        payloads: Mutex<BTreeMap<String, Vec<u8>>>,
        versions: Mutex<BTreeMap<String, Bytes>>,
        writes: Mutex<Vec<String>>,
        hidden: Mutex<BTreeSet<String>>,
        poison_sources: Mutex<BTreeSet<Sha256Digest>>,
        fail_range: Mutex<BTreeSet<String>>,
        reupload_on_open: Mutex<BTreeMap<String, Vec<u8>>>,
        delete_on_open: Mutex<BTreeSet<String>>,
        delete_on_native: Mutex<BTreeMap<String, String>>,
        block_native: Mutex<BTreeSet<String>>,
        native_started: tokio::sync::Notify,
        native_release: tokio::sync::Notify,
        poison_open: Mutex<BTreeSet<String>>,
        fail_stream: Mutex<BTreeSet<String>>,
        poison_verify: Mutex<BTreeSet<String>>,
        reupload_verify: Mutex<BTreeMap<String, Vec<u8>>>,
        denied_reads: Mutex<BTreeSet<String>>,
        raced_records: Mutex<BTreeSet<String>>,
        record_after_write: Mutex<BTreeMap<String, (Bytes, String)>>,
        opens: Mutex<BTreeMap<String, usize>>,
        etag: AtomicU64,
        stop_after: AtomicU64,
        lose_next: AtomicBool,
        drop_next: AtomicBool,
        race_next: AtomicBool,
        no_supplemental: AtomicBool,
        no_record_validators: AtomicBool,
        fail_list_followup: AtomicBool,
        cancel_list_followup: AtomicBool,
        delete_on_observe: Mutex<BTreeSet<String>>,
        fail_record_write_after_land: AtomicBool,
    }

    impl Bucket {
        fn next_etag(&self) -> String {
            format!("\"e{}\"", self.etag.fetch_add(1, Ordering::SeqCst) + 1)
        }

        /// A Hub-side upload through another client.
        fn put(&self, key: &str, bytes: &[u8]) -> String {
            let mut objects = self.objects.lock().unwrap();
            let etag = self.next_etag();
            let n = self.etag.load(Ordering::SeqCst);
            objects.insert(
                key.to_owned(),
                Blob {
                    bytes: bytes.to_vec(),
                    etag: etag.clone(),
                    modified: Some(format!("2026-12-03T00:00:{n:02}Z")),
                    content_id: Some(Sha256Digest::of(bytes).to_string()),
                },
            );
            etag
        }

        /// Seeds one directory listing entry: structure, never an object.
        fn seed_directory(&self, key: &str) {
            self.directories.lock().unwrap().insert(key.to_owned());
        }

        /// A same-size replacement can deliberately retain the prior listing
        /// stamp while changing its native content identity.
        fn replace_preserving_stamp(&self, key: &str, bytes: &[u8]) {
            let mut objects = self.objects.lock().unwrap();
            let modified = objects.get(key).and_then(|blob| blob.modified.clone());
            let etag = self.next_etag();
            objects.insert(
                key.to_owned(),
                Blob {
                    bytes: bytes.to_vec(),
                    etag,
                    modified,
                    content_id: Some(Sha256Digest::of(bytes).to_string()),
                },
            );
        }

        /// A Hub-side deletion through another client.
        fn direct_delete(&self, key: &str) {
            self.objects.lock().unwrap().remove(key);
        }

        /// Hides one key from every listing page (the listing-gap trap).
        fn hide(&self, key: &str) {
            self.hidden.lock().unwrap().insert(key.to_owned());
        }

        /// The next write's answer is lost after its effect lands.
        fn lose_next(&self) {
            self.lose_next.store(true, Ordering::SeqCst);
        }

        /// The next write's answer is lost and its effect never lands.
        fn drop_next(&self) {
            self.drop_next.store(true, Ordering::SeqCst);
        }

        /// The next write's guard loses its race and the effect never lands.
        fn race_next(&self) {
            self.race_next.store(true, Ordering::SeqCst);
        }

        /// The supplemental transport (object reads) is unavailable; native
        /// read-only listing and control records keep working.
        fn deny_supplemental(&self) {
            self.no_supplemental.store(true, Ordering::SeqCst);
        }

        /// Record reads answer like the production native bounded record path
        /// for read-only connections: the body arrives with no strong
        /// validator at all, and none is ever fabricated.
        fn deny_record_validators(&self) {
            self.no_record_validators.store(true, Ordering::SeqCst);
        }

        /// The listing transport fails on every page after the first: the
        /// walk keeps the first page and can never prove the rest of the
        /// tree.
        fn fail_listing_after_first_page(&self) {
            self.fail_list_followup.store(true, Ordering::SeqCst);
        }

        /// The second inventory page ends the round with cancellation.
        fn cancel_listing_after_first_page(&self) {
            self.cancel_list_followup.store(true, Ordering::SeqCst);
        }

        /// The old source disappears at cleanup's direct HEAD observation.
        fn delete_on_next_observe(&self, key: &str) {
            self.delete_on_observe
                .lock()
                .unwrap()
                .insert(key.to_owned());
        }

        /// One key is unservable for this connection (its object reads fail
        /// as read-only): its copy can not be proven at its key this round.
        fn deny_read_of(&self, key: &str) {
            self.denied_reads.lock().unwrap().insert(key.to_owned());
        }

        /// The next control-record write of one exact path loses its CAS
        /// race: a stale agreement the round must replan against.
        fn race_record_of(&self, key: &str) {
            self.raced_records.lock().unwrap().insert(key.to_owned());
        }

        /// The next shared-record CAS lands, then the process boundary fails
        /// before the normal local mirror update can run.
        fn fail_record_write_after_land(&self) {
            self.fail_record_write_after_land
                .store(true, Ordering::SeqCst);
        }

        /// The next ingest of this exact staged source finds its bytes
        /// changed underneath it: the retained source fails its real
        /// verification at the ingest boundary.
        fn poison_source_of(&self, sha256: Sha256Digest) {
            self.poison_sources.lock().unwrap().insert(sha256);
        }

        /// The retained range read of this object fails after its first
        /// chunk, before its staged snapshot row exists.
        fn fail_range_of(&self, object: &ObjectRef) {
            self.fail_range
                .lock()
                .unwrap()
                .insert(object.key.to_string());
        }

        /// The next GET of this exact key first lands a same-bytes Hub
        /// re-upload: the object gets a fresh strong validator after the HEAD
        /// and before this read proves the digest.
        fn reupload_on_next_open(&self, key: &str, bytes: &[u8]) {
            self.reupload_on_open
                .lock()
                .unwrap()
                .insert(key.to_owned(), bytes.to_vec());
        }

        /// The next GET of this exact key finds it gone: the listed-object
        /// race where the key vanished between the listing/HEAD and the read.
        fn delete_on_next_open(&self, key: &str) {
            self.delete_on_open.lock().unwrap().insert(key.to_owned());
        }

        /// When final native proof reobserves `observed`, delete `deleted`.
        /// The inventory has already completed and the agreement has loaded.
        fn delete_on_native_observation(&self, observed: &str, deleted: &str) {
            self.delete_on_native
                .lock()
                .unwrap()
                .insert(observed.to_owned(), deleted.to_owned());
        }

        /// Holds the next native observation after it starts, allowing the
        /// test to inspect the status projection during an unfinished proof.
        fn block_next_native_observation(&self, key: &str) {
            self.block_native.lock().unwrap().insert(key.to_owned());
        }

        /// The next GET of this exact key answers with a malformed response.
        fn poison_open_of(&self, key: &str) {
            self.poison_open.lock().unwrap().insert(key.to_owned());
        }

        /// The first GET of this exact key fails after its first body chunk,
        /// before the ordinary download has a snapshot row.
        fn fail_stream_of(&self, key: &str) {
            self.fail_stream.lock().unwrap().insert(key.to_owned());
        }

        /// The GET after the download of this exact key (the import's
        /// verification read) answers with a malformed response.
        fn poison_verify_of(&self, key: &str) {
            self.poison_verify.lock().unwrap().insert(key.to_owned());
        }

        /// A Hub re-upload lands between the download and the verification
        /// GET of this exact key: the verification read sees different bytes.
        fn reupload_verify_of(&self, key: &str, bytes: &[u8]) {
            self.reupload_verify
                .lock()
                .unwrap()
                .insert(key.to_owned(), bytes.to_vec());
        }

        fn etag(&self, key: &str) -> String {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .map(|blob| blob.etag.clone())
                .unwrap()
        }

        fn bytes_of(&self, key: &str) -> Option<Vec<u8>> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .map(|blob| blob.bytes.clone())
        }

        /// One key reports no native content identity (the service sends
        /// none): the identity fallback must then rely on digest evidence.
        fn strip_content_id_of(&self, key: &str) {
            self.objects
                .lock()
                .unwrap()
                .get_mut(key)
                .unwrap()
                .content_id = None;
        }

        /// The user-key write log: every write to an ordinary user key with
        /// the guard it carried. Control-record writes under `.hfdrive/` are
        /// bookkeeping, never mutations, and never join it.
        fn writes(&self) -> Vec<String> {
            self.writes.lock().unwrap().clone()
        }

        fn log(&self, line: String) {
            self.writes.lock().unwrap().push(line);
        }
    }

    #[derive(Clone)]
    struct EngineRemote {
        bucket: Arc<Bucket>,
    }

    impl Default for EngineRemote {
        fn default() -> Self {
            Self {
                bucket: Arc::new(Bucket::default()),
            }
        }
    }

    struct EngineOrdinaryRead {
        observed: OrdinaryObservation,
        body: Vec<u8>,
        at: usize,
        chunk: usize,
        fail_stream: bool,
    }

    impl hfdrive_publication::OrdinaryChunks for EngineOrdinaryRead {
        fn observed(&self) -> &OrdinaryObservation {
            &self.observed
        }

        async fn next_chunk(
            &mut self,
            _: &CancellationToken,
        ) -> Result<Option<Bytes>, PublicationError> {
            if self.fail_stream && self.at > 0 && self.at < self.body.len() {
                return Err(PublicationError::Transport);
            }
            if self.at >= self.body.len() {
                return Ok(None);
            }
            let end = (self.at + self.chunk).min(self.body.len());
            let piece = Bytes::copy_from_slice(&self.body[self.at..end]);
            self.at = end;
            Ok(Some(piece))
        }
    }

    struct EngineRangeRead {
        body: Vec<u8>,
        at: usize,
        end: usize,
        fail_stream: bool,
    }

    impl RangeSource for EngineRangeRead {
        async fn next_chunk(
            &mut self,
            _: &CancellationToken,
        ) -> Result<Option<Bytes>, RemoteError> {
            if self.fail_stream && self.at > 0 && self.at < self.end {
                return Err(RemoteError::Transport);
            }
            if self.at >= self.end {
                return Ok(None);
            }
            let end = (self.at + 7).min(self.end);
            let piece = Bytes::copy_from_slice(&self.body[self.at..end]);
            self.at = end;
            Ok(Some(piece))
        }

        fn cancel(&mut self) {}
    }

    impl RemoteOps for EngineRemote {
        type Reader = EngineRangeRead;
        type OrdinaryReader = EngineOrdinaryRead;
        type Events = crate::sync::test_support::UnusedEvents;

        fn event_source(&self) -> Result<Self::Events, RemoteError> {
            Err(RemoteError::Transport)
        }

        async fn read_head(
            &self,
            _: &CancellationToken,
        ) -> Result<Option<RemoteHead>, RemoteError> {
            panic!("unexpected catalog read in an ordinary engine scenario")
        }

        async fn initialize(
            &self,
            _: PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<InitOutcome, RemoteError> {
            panic!("unexpected initialization in an ordinary engine scenario")
        }

        async fn publish(
            &self,
            _: &RemoteHead,
            _: PublicationCandidate,
            _: &CancellationToken,
        ) -> Result<PublishResult, RemoteError> {
            panic!("unexpected publication in an ordinary engine scenario")
        }

        async fn resolve_uncertain(
            &self,
            _: &PublicationCandidate,
            _: Option<AncestryCursor>,
            _: &CancellationToken,
        ) -> Result<UncertainResolution, RemoteError> {
            panic!("unexpected ancestry resolution in an ordinary engine scenario")
        }

        async fn find_committed_operation(
            &self,
            _: CommitId,
            _: OperationId,
            _: &CancellationToken,
        ) -> Result<Option<CommitId>, RemoteError> {
            panic!("unexpected operation search in an ordinary engine scenario")
        }

        async fn read_metadata(
            &self,
            record: MetadataRecord,
            _: &CancellationToken,
        ) -> Result<Bytes, RemoteError> {
            match record {
                MetadataRecord::Version(version) => self
                    .bucket
                    .versions
                    .lock()
                    .unwrap()
                    .get(version.to_string().as_str())
                    .cloned()
                    .ok_or(RemoteError::RemoteContentUnavailable),
                _ => panic!("unexpected metadata record in an ordinary engine scenario"),
            }
        }

        async fn ingest_payload(
            &self,
            snapshot: &StableSnapshot,
            _: &CancellationToken,
        ) -> Result<IngestionCheckpoint, RemoteError> {
            if self
                .bucket
                .poison_sources
                .lock()
                .unwrap()
                .remove(&snapshot.sha256)
            {
                // The retained source changed underneath the ingest
                // boundary: the staged bytes no longer verify.
                std::fs::write(&snapshot.path, b"corrupt")
                    .map_err(|_| RemoteError::SourceChanged)?;
            }
            let bytes = std::fs::read(&snapshot.path).map_err(|_| RemoteError::SourceChanged)?;
            if bytes.len() as u64 != snapshot.size || Sha256Digest::of(&bytes) != snapshot.sha256 {
                return Err(RemoteError::SourceChanged);
            }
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
            committed: &CasCommitCheckpoint,
            _: &CancellationToken,
        ) -> Result<ObjectRef, RemoteError> {
            let bytes = std::fs::read(&snapshot.path).map_err(|_| RemoteError::SourceChanged)?;
            let key = format!("objects/{}", snapshot.upload_id);
            self.bucket.payloads.lock().unwrap().insert(key, bytes);
            Ok(ObjectRef {
                key: PayloadKey::new(snapshot.upload_id),
                sha256: committed.sha256,
                size: committed.size,
                xet_file_id: committed.xet_file_id.clone(),
            })
        }

        async fn open_range(
            &self,
            object: &ObjectRef,
            range: ByteRange,
            _: &RangeCache,
            _: &CancellationToken,
        ) -> Result<Self::Reader, RemoteError> {
            let body = self
                .bucket
                .payloads
                .lock()
                .unwrap()
                .get(&object.key.to_string())
                .cloned()
                .ok_or(RemoteError::RemoteContentUnavailable)?;
            Ok(EngineRangeRead {
                body,
                at: range.start() as usize,
                end: range.end_exclusive() as usize,
                fail_stream: self
                    .bucket
                    .fail_range
                    .lock()
                    .unwrap()
                    .remove(&object.key.to_string()),
            })
        }

        async fn probe_read(&self, _: &CancellationToken) -> Result<(), RemoteError> {
            Ok(())
        }

        async fn probe_write(&self, _: &CancellationToken) -> Result<(), RemoteError> {
            Ok(())
        }

        async fn list_ordinary(
            &self,
            cursor: Option<OrdinaryCursor>,
            _: &CancellationToken,
        ) -> Result<OrdinaryListing, RemoteError> {
            if cursor.is_some() && self.bucket.cancel_list_followup.load(Ordering::SeqCst) {
                return Err(RemoteError::Cancelled);
            }
            if cursor.is_some() && self.bucket.fail_list_followup.load(Ordering::SeqCst) {
                return Err(RemoteError::Transport);
            }
            const PAGE: usize = 2;
            let offset = match cursor {
                None => 0,
                Some(cursor) => cursor
                    .as_str()
                    .strip_prefix("page:")
                    .and_then(|rest| rest.parse::<usize>().ok())
                    .ok_or(RemoteError::InvalidResponse)?,
            };
            let objects = self.bucket.objects.lock().unwrap();
            let hidden = self.bucket.hidden.lock().unwrap();
            let mut entries: Vec<OrdinaryEntry> = objects
                .iter()
                .filter(|(key, _)| !hidden.contains(*key))
                .map(|(key, blob)| OrdinaryEntry {
                    key: key.clone(),
                    size: blob.bytes.len() as u64,
                    is_file: true,
                    modified: blob.modified.clone(),
                    content_id: blob.content_id.clone(),
                })
                .collect();
            for key in self.bucket.directories.lock().unwrap().iter() {
                if !hidden.contains(key) {
                    entries.push(OrdinaryEntry {
                        key: key.clone(),
                        size: 0,
                        is_file: false,
                        modified: None,
                        content_id: None,
                    });
                }
            }
            entries.sort_by(|left, right| left.key.cmp(&right.key));
            let total = entries.len();
            let stop_after = self.bucket.stop_after.load(Ordering::SeqCst);
            let entries: Vec<OrdinaryEntry> = entries.into_iter().skip(offset).take(PAGE).collect();
            let walked = offset.saturating_add(entries.len());
            let truncated = stop_after != 0 && u64::try_from(walked).unwrap_or(0) >= stop_after;
            let next = (!truncated && walked < total)
                .then(|| OrdinaryCursor::new(format!("page:{walked}")));
            Ok(OrdinaryListing { entries, next })
        }

        async fn observe_ordinary_native(
            &self,
            path: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Option<crate::sync::remote::NativeOrdinaryMetadata>, RemoteError> {
            if self
                .bucket
                .block_native
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                self.bucket.native_started.notify_one();
                self.bucket.native_release.notified().await;
            }
            if let Some(deleted) = self
                .bucket
                .delete_on_native
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                self.bucket.direct_delete(&deleted);
            }
            let objects = self.bucket.objects.lock().unwrap();
            Ok(objects
                .get(path.as_str())
                .map(|blob| crate::sync::remote::NativeOrdinaryMetadata {
                    size: blob.bytes.len() as u64,
                    content_id: blob.content_id.clone(),
                }))
        }

        async fn observe_ordinary(
            &self,
            path: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Option<OrdinaryObject>, RemoteError> {
            if self
                .bucket
                .delete_on_observe
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                self.bucket.direct_delete(path.as_str());
            }
            if self.bucket.no_supplemental.load(Ordering::SeqCst)
                || self
                    .bucket
                    .denied_reads
                    .lock()
                    .unwrap()
                    .contains(path.as_str())
            {
                return Err(RemoteError::ReadOnly);
            }
            let objects = self.bucket.objects.lock().unwrap();
            Ok(objects.get(path.as_str()).map(|blob| OrdinaryObject {
                size: blob.bytes.len() as u64,
                validator: blob.etag.clone(),
            }))
        }

        async fn open_ordinary(
            &self,
            path: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Self::OrdinaryReader, RemoteError> {
            if self.bucket.no_supplemental.load(Ordering::SeqCst)
                || self
                    .bucket
                    .denied_reads
                    .lock()
                    .unwrap()
                    .contains(path.as_str())
            {
                return Err(RemoteError::ReadOnly);
            }
            if self
                .bucket
                .poison_open
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                return Err(RemoteError::InvalidResponse);
            }
            {
                let mut opens = self.bucket.opens.lock().unwrap();
                let count = opens.entry(path.as_str().to_owned()).or_insert(0);
                *count += 1;
                if *count >= 2 {
                    if self
                        .bucket
                        .poison_verify
                        .lock()
                        .unwrap()
                        .remove(path.as_str())
                    {
                        return Err(RemoteError::InvalidResponse);
                    }
                    if let Some(bytes) = self
                        .bucket
                        .reupload_verify
                        .lock()
                        .unwrap()
                        .remove(path.as_str())
                    {
                        // A Hub edit landed between the download and this
                        // verification GET: different bytes, same key.
                        let mut objects = self.bucket.objects.lock().unwrap();
                        let etag = self.bucket.next_etag();
                        let n = self.bucket.etag.load(Ordering::SeqCst);
                        let content_id = Some(Sha256Digest::of(&bytes).to_string());
                        objects.insert(
                            path.as_str().to_owned(),
                            Blob {
                                bytes,
                                etag,
                                modified: Some(format!("2026-12-03T00:00:{n:02}Z")),
                                content_id,
                            },
                        );
                    }
                }
            }
            if self
                .bucket
                .delete_on_open
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                // The listed-object race: the key vanished before this GET.
                self.bucket.objects.lock().unwrap().remove(path.as_str());
            }
            let mut objects = self.bucket.objects.lock().unwrap();
            if let Some(bytes) = self
                .bucket
                .reupload_on_open
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                // A same-bytes Hub re-upload lands between the HEAD and this
                // GET: a fresh strong validator, and this read is what proves
                // the (unchanged) digest.
                let etag = self.bucket.next_etag();
                let n = self.bucket.etag.load(Ordering::SeqCst);
                let content_id = Some(Sha256Digest::of(&bytes).to_string());
                objects.insert(
                    path.as_str().to_owned(),
                    Blob {
                        bytes,
                        etag,
                        modified: Some(format!("2026-12-03T00:00:{n:02}Z")),
                        content_id,
                    },
                );
            }
            let Some(blob) = objects.get(path.as_str()) else {
                return Err(RemoteError::RemoteContentUnavailable);
            };
            Ok(EngineOrdinaryRead {
                observed: OrdinaryObservation::from_parts(
                    path.clone(),
                    blob.bytes.len() as u64,
                    OpaqueEtag::new(blob.etag.clone()).map_err(|_| RemoteError::InvalidResponse)?,
                ),
                body: blob.bytes.clone(),
                at: 0,
                chunk: 3,
                fail_stream: self
                    .bucket
                    .fail_stream
                    .lock()
                    .unwrap()
                    .remove(path.as_str()),
            })
        }

        async fn write_ordinary(
            &self,
            path: &OrdinaryPath,
            guard: OrdinaryGuard,
            source: &StableSnapshot,
            cancel: &CancellationToken,
        ) -> Result<OrdinaryWriteOutcome, RemoteError> {
            if cancel.is_cancelled() {
                return Err(RemoteError::Cancelled);
            }
            let bytes = std::fs::read(&source.path).map_err(|_| RemoteError::SourceChanged)?;
            if bytes.len() as u64 != source.size || Sha256Digest::of(&bytes) != source.sha256 {
                return Err(RemoteError::SourceChanged);
            }
            let guard_text = match &guard {
                OrdinaryGuard::Create => "create".to_owned(),
                OrdinaryGuard::Replace(etag) => format!("replace:{}", etag.as_str()),
            };
            self.bucket
                .log(format!("ordinary {} {}", path.as_str(), guard_text));
            let mut objects = self.bucket.objects.lock().unwrap();
            match &guard {
                OrdinaryGuard::Create if objects.contains_key(path.as_str()) => {
                    return Ok(OrdinaryWriteOutcome::PreconditionFailed);
                }
                OrdinaryGuard::Replace(expected)
                    if !objects
                        .get(path.as_str())
                        .is_some_and(|blob| blob.etag == expected.as_str()) =>
                {
                    return Ok(OrdinaryWriteOutcome::PreconditionFailed);
                }
                _ => {}
            }
            if self.bucket.race_next.swap(false, Ordering::SeqCst) {
                // The destination changed between observation and write: the
                // guard lost its race and the existing bytes are untouched.
                return Ok(OrdinaryWriteOutcome::PreconditionFailed);
            }
            let land = !self.bucket.drop_next.swap(false, Ordering::SeqCst);
            let lose = self.bucket.lose_next.swap(false, Ordering::SeqCst);
            if !land {
                return Ok(OrdinaryWriteOutcome::Ambiguous);
            }
            let etag = self.bucket.next_etag();
            let n = self.bucket.etag.load(Ordering::SeqCst);
            let content_id = Some(source.sha256.to_string());
            objects.insert(
                path.as_str().to_owned(),
                Blob {
                    bytes,
                    etag: etag.clone(),
                    modified: Some(format!("2026-12-03T00:00:{n:02}Z")),
                    content_id,
                },
            );
            if let Some((bytes, validator)) = self
                .bucket
                .record_after_write
                .lock()
                .unwrap()
                .remove(path.as_str())
            {
                // A peer's already-CASed agreement lands after this device's
                // ordinary PUT but before its destination proof and settlement.
                let key = hfdrive_core::path_agreement::entry_key(path)
                    .as_str()
                    .to_owned();
                self.bucket
                    .records
                    .lock()
                    .unwrap()
                    .insert(key, (bytes, validator));
            }
            if lose {
                // The effect landed but its answer was lost: unknown until
                // the destination bytes decide.
                return Ok(OrdinaryWriteOutcome::Ambiguous);
            }
            Ok(OrdinaryWriteOutcome::Committed(OrdinaryObject {
                size: source.size,
                validator: etag,
            }))
        }

        async fn read_sync_record(
            &self,
            path: &OrdinaryPath,
            _: &CancellationToken,
        ) -> Result<Option<SyncRecord>, RemoteError> {
            let key = hfdrive_core::path_agreement::entry_key(path)
                .as_str()
                .to_owned();
            Ok(self
                .bucket
                .records
                .lock()
                .unwrap()
                .get(&key)
                .map(|(bytes, etag)| SyncRecord {
                    bytes: bytes.clone(),
                    validator: (!self.bucket.no_record_validators.load(Ordering::SeqCst)).then(
                        || {
                            OpaqueEtag::new(etag.clone())
                                .map_err(|_| RemoteError::InvalidResponse)
                                .unwrap()
                        },
                    ),
                }))
        }

        async fn write_sync_record(
            &self,
            path: &OrdinaryPath,
            guard: OrdinaryGuard,
            bytes: Bytes,
            _: &CancellationToken,
        ) -> Result<OrdinaryWriteOutcome, RemoteError> {
            let key = hfdrive_core::path_agreement::entry_key(path)
                .as_str()
                .to_owned();
            assert!(
                key.starts_with(".hfdrive/sync/entries/"),
                "every non-user key is under .hfdrive/"
            );
            // Control-record writes are bookkeeping under `.hfdrive/`, never
            // mutations: only user-key writes join the write log.
            let mut records = self.bucket.records.lock().unwrap();
            if self
                .bucket
                .raced_records
                .lock()
                .unwrap()
                .contains(path.as_str())
            {
                // The record is contended: every CAS of this exact path loses
                // its race until the contention clears.
                return Ok(OrdinaryWriteOutcome::PreconditionFailed);
            }
            match &guard {
                OrdinaryGuard::Create if records.contains_key(&key) => {
                    return Ok(OrdinaryWriteOutcome::PreconditionFailed);
                }
                OrdinaryGuard::Replace(expected)
                    if !records
                        .get(&key)
                        .is_some_and(|(_, etag)| *etag == expected.as_str()) =>
                {
                    return Ok(OrdinaryWriteOutcome::PreconditionFailed);
                }
                _ => {}
            }
            let etag = self.bucket.next_etag();
            records.insert(key, (bytes, etag));
            if self
                .bucket
                .fail_record_write_after_land
                .swap(false, Ordering::SeqCst)
            {
                return Err(RemoteError::Transport);
            }
            // Exactly like the production control answers: a success carries
            // no destination evidence and settles against actual bytes.
            Ok(OrdinaryWriteOutcome::Ambiguous)
        }
    }

    // -----------------------------------------------------------------------
    // Harness
    // -----------------------------------------------------------------------

    fn binding(fixture: &TestConnection) -> hfdrive_core::path_agreement::AgreementBinding {
        ordinary_agreement::binding(
            hfdrive_core::storage::OwnerId::new("test-owner".to_owned()).unwrap(),
            hfdrive_core::storage::BucketId::new("test-bucket".to_owned()).unwrap(),
            fixture.workspace,
            fixture.root_item,
        )
    }

    fn context<'a>(
        fixture: &'a TestConnection,
        remote: &'a EngineRemote,
        scheduler: &'a Scheduler,
        cancel: &'a CancellationToken,
        writable: bool,
    ) -> OrdinaryContext<'a, EngineRemote> {
        OrdinaryContext {
            state: &fixture.account,
            remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item: fixture.root_item,
            binding: binding(fixture),
            root: &fixture.root,
            staging_dir: fixture.directory.path(),
            scheduler,
            writable,
            deferred_paths: BTreeSet::new(),
            local_paths: BTreeMap::new(),
            local_content: BTreeMap::new(),
            cancel,
        }
    }

    fn root_state(root_item: ItemId) -> ItemState {
        let record = ItemRecord {
            item_id: root_item,
            parent_id: None,
            name: String::new(),
            kind: ItemKind::Directory,
            item_revision: OperationId::new(),
            content_version_id: None,
            deleted: false,
            content_operation: OperationId::new(),
            location_operation: OperationId::new(),
            deletion_operation: None,
        };
        ItemState::from_record(&record, None, None).unwrap()
    }

    fn file_record(
        item_id: ItemId,
        parent: ItemId,
        name: &str,
        version: VersionId,
        revision: OperationId,
    ) -> ItemRecord {
        ItemRecord {
            item_id,
            parent_id: Some(parent),
            name: name.to_owned(),
            kind: ItemKind::File,
            item_revision: revision,
            content_version_id: Some(version),
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        }
    }

    fn file_state(record: &ItemRecord, sha256: Sha256Digest, size: u64) -> ItemState {
        ItemState::from_record(record, Some(sha256), Some(size)).unwrap()
    }

    fn view(items: Vec<ItemState>) -> CatalogView {
        CatalogView::new(items).unwrap()
    }

    fn planned_version(version: VersionId, object: ObjectRef, name: &str) -> PlannedVersion {
        PlannedVersion {
            version_id: version,
            object,
            display: DisplayMetadata {
                name: name.to_owned(),
                modified_at: "2026-12-03T00:00:00Z".to_owned(),
            },
        }
    }

    fn plan_for(
        workspace: hfdrive_core::ids::WorkspaceId,
        ops: Vec<RemoteOp>,
        versions: Vec<PlannedVersion>,
    ) -> ReconcilePlan {
        ReconcilePlan {
            workspace_id: workspace,
            mode: ReconcileMode::Writable,
            remote_ops: ops,
            versions,
            changes: Vec::new(),
            operation_ids: Vec::new(),
            local_actions: Vec::new(),
            conflicts: Vec::new(),
            aliases: Vec::new(),
            intents: Vec::new(),
        }
    }

    /// One retained payload already bound in the managed object store.
    fn seed_payload(bucket: &Bucket, bytes: &[u8]) -> ObjectRef {
        let sha256 = Sha256Digest::of(bytes);
        let upload_id = UploadId::new();
        bucket
            .payloads
            .lock()
            .unwrap()
            .insert(format!("objects/{upload_id}"), bytes.to_vec());
        ObjectRef {
            key: PayloadKey::new(upload_id),
            sha256,
            size: bytes.len() as u64,
            xet_file_id: XetFileId::new(sha256.to_string()).unwrap(),
        }
    }

    /// A flushed stable capture file for one ordinary write source.
    fn staged_source(
        fixture: &TestConnection,
        upload_id: UploadId,
        bytes: &[u8],
    ) -> StableSnapshot {
        let sha256 = Sha256Digest::of(bytes);
        let snapshot_id = SnapshotId::new();
        let path = fixture.directory.path().join(format!("{snapshot_id}.snap"));
        std::fs::write(&path, bytes).unwrap();
        StableSnapshot {
            snapshot_id,
            upload_id,
            path,
            size: bytes.len() as u64,
            sha256,
        }
    }

    /// A planning overlay whose frozen destination guard for one path is the
    /// exact validator captured while planning.
    fn frozen_overlay(
        path: &OrdinaryPath,
        size: u64,
        sha256: Sha256Digest,
        validator: String,
    ) -> OrdinaryOverlay {
        let mut overlay = OrdinaryOverlay::default();
        overlay.guards.insert(
            path.clone(),
            Some(DestinationEvidence {
                size,
                sha256,
                validator,
            }),
        );
        overlay
    }

    /// Revalidates exactly one old-name cleanup without running the
    /// destination's own pending transition in the same round.
    async fn refresh_cleanup(
        ctx: &OrdinaryContext<'_, EngineRemote>,
        committed: &CatalogView,
        source: &OrdinaryPath,
    ) -> hfdrive_core::path_agreement::PathAgreement {
        let work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            source,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = work.record.pending.clone().unwrap();
        let object = ctx
            .remote
            .observe_ordinary(source, ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        let mut paths = Occupancy::from_view(committed, ctx.root_item).unwrap();
        let committed = paths.get(source).cloned();
        let mut overlay = OrdinaryOverlay::default();
        step_cleanup_present(
            ctx,
            source,
            &object,
            &work,
            &pending,
            committed,
            &mut paths,
            &mut overlay,
        )
        .await
        .unwrap();
        ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            source,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap()
        .record
    }

    /// A committed version record bound to one retained payload: a moved
    /// file's unchanged content is read back through it.
    fn seed_version(
        bucket: &Bucket,
        workspace: hfdrive_core::ids::WorkspaceId,
        version: VersionId,
        object: &ObjectRef,
        name: &str,
    ) {
        let record = hfdrive_core::format::VersionV1 {
            format: hfdrive_core::format::FORMAT_NAME.to_owned(),
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            workspace_id: workspace,
            version_id: version,
            object_key: object.key,
            size: object.size,
            sha256: object.sha256,
            xet_file_id: Some(object.xet_file_id.clone()),
            display: DisplayMetadata {
                name: name.to_owned(),
                modified_at: "2026-12-03T00:00:00Z".to_owned(),
            },
        };
        bucket.versions.lock().unwrap().insert(
            version.to_string(),
            Bytes::from(hfdrive_core::format::to_version_bytes(&record).unwrap()),
        );
    }

    async fn agreement(
        fixture: &TestConnection,
        path: &OrdinaryPath,
    ) -> Option<hfdrive_core::path_agreement::PathAgreement> {
        fixture
            .account
            .path_agreement(fixture.connection, path.clone())
            .await
            .unwrap()
            .map(|row| {
                hfdrive_core::path_agreement::from_bytes(row.row.record_json.as_bytes()).unwrap()
            })
    }

    fn path(key: &str) -> OrdinaryPath {
        OrdinaryPath::new(key.to_owned()).unwrap()
    }

    /// Adopts one Hub-side file end to end (import, overlay commit, settle)
    /// and returns the resulting committed catalog.
    async fn adopt(
        fixture: &TestConnection,
        ctx: &OrdinaryContext<'_, EngineRemote>,
        remote: &EngineRemote,
        committed: &CatalogView,
        key: &str,
        bytes: &[u8],
    ) -> CatalogView {
        remote.bucket.put(key, bytes);
        let overlay = collect_ordinary(ctx, committed).await.unwrap();
        let next = apply_ops(committed, &overlay.ops, &overlay.versions).unwrap();
        let settle = collect_ordinary(ctx, &next).await.unwrap();
        assert!(
            settle.ops.is_empty(),
            "the settled pass plans nothing further"
        );
        assert!(
            agreement(fixture, &path(key))
                .await
                .unwrap()
                .pending
                .is_none()
        );
        next
    }

    struct ResolvedWriteScenario {
        fixture: TestConnection,
        remote: EngineRemote,
        scheduler: Scheduler,
        cancel: CancellationToken,
        path: OrdinaryPath,
        item: ItemState,
        operation: OperationId,
        version: VersionId,
        object: ObjectRef,
    }

    /// A resolved local content operation whose ordinary key still holds its
    /// dispatched bytes and whose shared Publish transition has not settled.
    /// The committed catalog is supplied by each test, covering re-binding,
    /// repair, deletion and CAS-race branches from the same durable state.
    async fn resolved_write_scenario(bytes: &[u8]) -> ResolvedWriteScenario {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let adopted = adopt(&fixture, &ctx, &remote, &root, "a.txt", bytes).await;
        let item = state_at(&adopted, fixture.root_item, "a.txt");
        let path = path("a.txt");
        let decided = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path,
            ctx.cancel,
        )
        .await
        .unwrap();
        let operation = OperationId::new();
        let version = VersionId::new();
        let object = seed_payload(&remote.bucket, bytes);
        let mut staging = ordinary_agreement::staging(operation, object.key.upload_id(), version);
        staging.object = Some(object.clone());
        staging.validator = Some(remote.bucket.etag("a.txt"));
        staging.item_id = Some(*item.item_id.as_uuid());
        staging.catalog_operation = Some(*operation.as_uuid());
        ordinary_agreement::record_pending(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path,
            decided.as_ref(),
            item.item_id,
            TransitionKind::Publish,
            DesiredState::Content {
                size: bytes.len() as u64,
                sha256: Sha256Digest::of(bytes),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    bytes.len() as u64,
                    Sha256Digest::of(bytes),
                    object.key.upload_id(),
                )),
                destination: Some(DestinationEvidence {
                    size: bytes.len() as u64,
                    sha256: Sha256Digest::of(bytes),
                    validator: remote.bucket.etag("a.txt"),
                }),
            },
            None,
            Some(staging),
            Some(operation),
            ctx.cancel,
        )
        .await
        .unwrap();
        let entry = hfdrive_state::OutboxEntry {
            connection_id: fixture.connection,
            operation_id: operation,
            item_id: Some(item.item_id),
            base_commit: None,
            base_json: None,
            observed_generation: 1,
            intent_json: serde_json::to_value(crate::sync::outbox::SyncIntent::Content {
                item_id: *item.item_id.as_uuid(),
                content: crate::sync::outbox::PendingContent {
                    upload_id: *object.key.upload_id().as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: "2026-12-07T00:00:00Z".to_owned(),
                },
            })
            .unwrap(),
            state: hfdrive_state::OutboxState::Observed,
            snapshot_id: None,
            object_ref: Some(object.clone()),
            candidate_commit: None,
            candidate_head_json: None,
            expected_etag: None,
            retry_class: hfdrive_state::RetryClass::None,
            next_attempt_at_ms: None,
        };
        fixture.account.record_outbox(entry).await.unwrap();
        let snapshot_id = hfdrive_core::ids::SnapshotId::new();
        let snapshot_path = fixture.directory.path().join("resolved-write.snap");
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
            .complete_snapshot(
                fixture.connection,
                snapshot_id,
                bytes.len() as u64,
                Sha256Digest::of(bytes),
            )
            .await
            .unwrap();
        for transition in [
            hfdrive_state::OutboxTransition::SnapshotReady { snapshot_id },
            hfdrive_state::OutboxTransition::PayloadReady {
                object_ref: object.clone(),
            },
            hfdrive_state::OutboxTransition::MetadataReady {
                candidate_commit: CommitId::new(),
                candidate_head_json: serde_json::Value::Null,
                expected_etag: "\"resolved\"".to_owned(),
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
        crate::sync::apply::complete_publication(&fixture.account, fixture.connection, operation)
            .await
            .unwrap();
        ResolvedWriteScenario {
            fixture,
            remote,
            scheduler,
            cancel,
            path,
            item,
            operation,
            version,
            object,
        }
    }

    fn resolved_committed(scenario: &ResolvedWriteScenario, state: ItemState) -> CatalogView {
        view(vec![root_state(scenario.fixture.root_item), state])
    }

    async fn step_resolved_pending(
        scenario: &ResolvedWriteScenario,
        committed: &CatalogView,
        committed_item: ItemState,
    ) -> OrdinaryOverlay {
        let ctx = context(
            &scenario.fixture,
            &scenario.remote,
            &scenario.scheduler,
            &scenario.cancel,
            true,
        );
        let mut paths = Occupancy::from_view(committed, scenario.fixture.root_item).unwrap();
        let mut overlay = OrdinaryOverlay::default();
        let listed = synthetic_entry(&scenario.path, scenario.object.size);
        let work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &scenario.path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = work.record.pending.clone().unwrap();
        let owns_dead_staging = work.staging.as_ref().is_some_and(|staging| {
            staging.object.as_ref().is_some_and(|object| {
                object.size == scenario.object.size && object.sha256 == scenario.object.sha256
            })
        });
        if pending.operation_id == scenario.operation {
            assert!(owns_dead_staging, "{:?}", work.staging);
        }
        if owns_dead_staging {
            let staging = work.staging.as_ref().unwrap();
            assert_eq!(
                staging.catalog_operation,
                Some(*scenario.operation.as_uuid()),
                "the pending staging must name the resolved catalog operation"
            );
            let row = ctx
                .state
                .outbox_entry(ctx.connection, scenario.operation)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.state, hfdrive_state::OutboxState::Complete);
            assert_eq!(row.object_ref, Some(scenario.object.clone()));
            assert!(matches!(
                own_dispatched_write(&ctx, &work, scenario.object.size, &scenario.object.sha256)
                    .await
                    .unwrap(),
                Some(OwnWrite::Resolved)
            ));
        }
        let historical_paths = paths.clone();
        step_pending(
            &ctx,
            &scenario.path,
            &scenario.path,
            Some(&listed),
            &work,
            &pending,
            Some(committed_item),
            true,
            &historical_paths,
            &mut paths,
            &mut overlay,
        )
        .await
        .unwrap();
        overlay
    }

    #[tokio::test]
    async fn interrupted_resolved_write_repair_restarts_without_overlay_import() {
        let scenario = resolved_write_scenario(b"dead write").await;
        let base_bytes = b"settled base";
        let base_object = seed_payload(&scenario.remote.bucket, base_bytes);
        let base_version = VersionId::new();
        let base_revision = OperationId::new();
        seed_version(
            &scenario.remote.bucket,
            scenario.fixture.workspace,
            base_version,
            &base_object,
            "a.txt",
        );
        let base = file_state(
            &file_record(
                scenario.item.item_id,
                scenario.fixture.root_item,
                "a.txt",
                base_version,
                base_revision,
            ),
            Sha256Digest::of(base_bytes),
            base_bytes.len() as u64,
        );
        let committed = resolved_committed(&scenario, base.clone());
        let dead_validator = scenario.remote.bucket.etag("a.txt");
        scenario.remote.bucket.drop_next();
        let interrupted = step_resolved_pending(&scenario, &committed, base.clone()).await;
        assert!(interrupted.ops.is_empty(), "{:?}", interrupted.ops);
        assert!(interrupted.versions.is_empty());
        assert!(interrupted.drift > 0);
        assert_eq!(
            scenario.remote.bucket.bytes_of("a.txt").unwrap(),
            b"dead write"
        );

        // Restart from the same shared repair record. The second step does
        // not import the dead bytes as an overlay; it re-drives the settled
        // payload under the validator that proved those dead bytes.
        let repaired = step_resolved_pending(&scenario, &committed, base).await;
        assert!(repaired.ops.is_empty());
        assert!(repaired.versions.is_empty());
        assert_eq!(
            scenario.remote.bucket.bytes_of("a.txt").unwrap(),
            base_bytes
        );
        assert_eq!(
            scenario.remote.bucket.writes().last().unwrap(),
            &format!("ordinary a.txt replace:{dead_validator}")
        );
        let settled = agreement(&scenario.fixture, &scenario.path).await.unwrap();
        assert!(settled.pending.is_none());
        assert!(matches!(
            settled.agreed,
            AgreedState::Present(content) if content.version_id == base_version
        ));
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn resolved_equal_bytes_settle_onto_rebound_version() {
        let scenario = resolved_write_scenario(b"same bytes").await;
        let rebound_version = VersionId::new();
        let rebound_revision = OperationId::new();
        assert_ne!(rebound_version, scenario.version);
        let rebound = file_state(
            &file_record(
                scenario.item.item_id,
                scenario.fixture.root_item,
                "a.txt",
                rebound_version,
                rebound_revision,
            ),
            Sha256Digest::of(b"same bytes"),
            10,
        );
        let committed = resolved_committed(&scenario, rebound.clone());
        let overlay = step_resolved_pending(&scenario, &committed, rebound).await;
        assert!(overlay.ops.is_empty());
        assert!(overlay.versions.is_empty());
        assert!(scenario.remote.bucket.writes().is_empty());
        let settled = agreement(&scenario.fixture, &scenario.path).await.unwrap();
        assert!(settled.pending.is_none());
        assert!(matches!(
            settled.agreed,
            AgreedState::Present(content)
                if content.version_id == rebound_version && content.revision == rebound_revision
        ));
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn resolved_write_on_tombstoned_item_records_exact_delete_cleanup() {
        let scenario = resolved_write_scenario(b"dead bytes").await;
        let revision = OperationId::new();
        let mut record = file_record(
            scenario.item.item_id,
            scenario.fixture.root_item,
            "a.txt",
            VersionId::new(),
            revision,
        );
        record.deleted = true;
        record.deletion_operation = Some(revision);
        let tombstone = file_state(&record, Sha256Digest::of(b"dead bytes"), 10);
        let committed = resolved_committed(&scenario, tombstone.clone());
        let validator = scenario.remote.bucket.etag("a.txt");
        let overlay = step_resolved_pending(&scenario, &committed, tombstone).await;
        assert!(overlay.ops.is_empty());
        assert!(overlay.versions.is_empty());
        assert_eq!(
            scenario.remote.bucket.bytes_of("a.txt").unwrap(),
            b"dead bytes"
        );
        let work = ordinary_agreement::load(
            &scenario.fixture.account,
            &scenario.remote,
            scenario.fixture.connection,
            &binding(&scenario.fixture),
            &scenario.path,
            &scenario.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = work.record.pending.unwrap();
        assert_eq!(pending.kind, TransitionKind::Delete);
        assert_eq!(pending.desired, DesiredState::Deleted);
        assert_eq!(pending.operation_id, scenario.operation);
        assert_eq!(pending.manual_action.as_deref(), Some(MANUAL_DELETE_PATH));
        assert_eq!(
            pending.evidence.destination,
            Some(DestinationEvidence {
                size: 10,
                sha256: Sha256Digest::of(b"dead bytes"),
                validator,
            })
        );
        scenario.fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn resolved_write_on_moved_item_requires_destination_verified_rename_cleanup() {
        for destination_safe in [true, false] {
            let scenario = resolved_write_scenario(b"dead bytes").await;
            let moved_bytes = b"moved content";
            let moved_version = VersionId::new();
            let moved_revision = OperationId::new();
            let moved = file_state(
                &file_record(
                    scenario.item.item_id,
                    scenario.fixture.root_item,
                    "b.txt",
                    moved_version,
                    moved_revision,
                ),
                Sha256Digest::of(moved_bytes),
                moved_bytes.len() as u64,
            );
            let committed = view(vec![root_state(scenario.fixture.root_item), moved]);
            scenario.remote.bucket.put(
                "b.txt",
                if destination_safe {
                    moved_bytes
                } else {
                    b"peer replace"
                },
            );
            let ctx = context(
                &scenario.fixture,
                &scenario.remote,
                &scenario.scheduler,
                &scenario.cancel,
                true,
            );
            let mut paths = Occupancy::from_view(&committed, scenario.fixture.root_item).unwrap();
            let historical_paths = paths.clone();
            let mut overlay = OrdinaryOverlay::default();
            let work = ordinary_agreement::load(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                &scenario.path,
                ctx.cancel,
            )
            .await
            .unwrap()
            .unwrap();
            let pending = work.record.pending.clone().unwrap();
            let listed = synthetic_entry(&scenario.path, scenario.object.size);
            step_pending(
                &ctx,
                &scenario.path,
                &scenario.path,
                Some(&listed),
                &work,
                &pending,
                None,
                true,
                &historical_paths,
                &mut paths,
                &mut overlay,
            )
            .await
            .unwrap();

            assert_eq!(
                scenario.remote.bucket.bytes_of("a.txt").unwrap(),
                b"dead bytes"
            );
            let work = ordinary_agreement::load(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                &scenario.path,
                ctx.cancel,
            )
            .await
            .unwrap()
            .unwrap();
            let pending = work.record.pending.unwrap();
            assert_eq!(pending.kind, TransitionKind::RenameCleanup);
            assert_eq!(
                pending.desired,
                DesiredState::RenameCleanup {
                    destination: path("b.txt")
                }
            );
            assert_eq!(
                pending.manual_action.as_deref(),
                destination_safe.then_some(MANUAL_REMOVE_OLD_NAME)
            );
            let destination = pending.evidence.candidate.unwrap();
            assert_eq!(destination.size, moved_bytes.len() as u64);
            assert_eq!(destination.sha256, Sha256Digest::of(moved_bytes));
            scenario.fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn repair_settle_defers_to_peer_pending_record_after_dispatch() {
        let scenario = resolved_write_scenario(b"dead write").await;
        let base_bytes = b"settled base";
        let base_object = seed_payload(&scenario.remote.bucket, base_bytes);
        let base_version = VersionId::new();
        let base_revision = OperationId::new();
        seed_version(
            &scenario.remote.bucket,
            scenario.fixture.workspace,
            base_version,
            &base_object,
            "a.txt",
        );
        let base = file_state(
            &file_record(
                scenario.item.item_id,
                scenario.fixture.root_item,
                "a.txt",
                base_version,
                base_revision,
            ),
            Sha256Digest::of(base_bytes),
            base_bytes.len() as u64,
        );
        let committed = resolved_committed(&scenario, base.clone());
        let dead_validator = scenario.remote.bucket.etag("a.txt");
        let entry_key = hfdrive_core::path_agreement::entry_key(&scenario.path)
            .as_str()
            .to_owned();
        let original_shared = scenario
            .remote
            .bucket
            .records
            .lock()
            .unwrap()
            .get(&entry_key)
            .cloned()
            .unwrap();

        // Build the peer's real durable transition, then restore the original
        // shared record so this device's production repair starts from its own
        // old decision. The test bucket installs the captured peer CAS after
        // the repair PUT and before the repair's settlement proof.
        let peer = device_fixture(scenario.fixture.workspace, scenario.fixture.root_item).await;
        let peer_work = ordinary_agreement::load(
            &peer.account,
            &scenario.remote,
            peer.connection,
            &binding(&peer),
            &scenario.path,
            &scenario.cancel,
        )
        .await
        .unwrap();
        let peer_operation = OperationId::new();
        let peer_version = VersionId::new();
        let peer_object = seed_payload(&scenario.remote.bucket, b"peer transition");
        let mut peer_staging =
            ordinary_agreement::staging(peer_operation, peer_object.key.upload_id(), peer_version);
        peer_staging.object = Some(peer_object.clone());
        peer_staging.item_id = Some(*scenario.item.item_id.as_uuid());
        peer_staging.catalog_operation = Some(*peer_operation.as_uuid());
        let peer_record = ordinary_agreement::record_pending(
            &peer.account,
            &scenario.remote,
            peer.connection,
            &binding(&peer),
            &scenario.path,
            peer_work.as_ref(),
            scenario.item.item_id,
            TransitionKind::Publish,
            DesiredState::Content {
                size: peer_object.size,
                sha256: peer_object.sha256,
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    peer_object.size,
                    peer_object.sha256,
                    peer_object.key.upload_id(),
                )),
                destination: Some(DestinationEvidence {
                    size: scenario.object.size,
                    sha256: scenario.object.sha256,
                    validator: dead_validator.clone(),
                }),
            },
            None,
            Some(peer_staging),
            Some(peer_operation),
            &scenario.cancel,
        )
        .await
        .unwrap();
        let peer_shared = scenario
            .remote
            .bucket
            .records
            .lock()
            .unwrap()
            .get(&entry_key)
            .cloned()
            .unwrap();
        scenario
            .remote
            .bucket
            .records
            .lock()
            .unwrap()
            .insert(entry_key, original_shared);
        scenario
            .remote
            .bucket
            .record_after_write
            .lock()
            .unwrap()
            .insert(scenario.path.as_str().to_owned(), peer_shared);

        // Collection drives the actual resolved-write repair: planning,
        // pending installation, guarded dispatch, destination verification
        // and settlement all run in their production order.
        let overlay = step_resolved_pending(&scenario, &committed, base).await;
        assert!(overlay.drift > 0);
        assert_eq!(
            scenario.remote.bucket.bytes_of("a.txt").unwrap(),
            base_bytes
        );
        assert_eq!(
            scenario.remote.bucket.writes().last().unwrap(),
            &format!("ordinary a.txt replace:{dead_validator}")
        );
        let shared = scenario
            .remote
            .read_sync_record(&scenario.path, &scenario.cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            shared.bytes.as_ref(),
            hfdrive_core::path_agreement::to_bytes(&peer_record.record)
                .unwrap()
                .as_slice(),
            "the peer's newer pending record survives the deferred settlement"
        );
        scenario.fixture.state.close().await.unwrap();
        peer.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn repair_replans_when_peer_settles_before_installation() {
        let scenario = resolved_write_scenario(b"old A").await;
        let repair_bytes = b"repair B";
        let repair_object = seed_payload(&scenario.remote.bucket, repair_bytes);
        let repair_version = VersionId::new();
        let repair_revision = OperationId::new();
        seed_version(
            &scenario.remote.bucket,
            scenario.fixture.workspace,
            repair_version,
            &repair_object,
            "a.txt",
        );
        let repair = file_state(
            &file_record(
                scenario.item.item_id,
                scenario.fixture.root_item,
                "a.txt",
                repair_version,
                repair_revision,
            ),
            Sha256Digest::of(repair_bytes),
            repair_bytes.len() as u64,
        );
        let ctx = context(
            &scenario.fixture,
            &scenario.remote,
            &scenario.scheduler,
            &scenario.cancel,
            true,
        );
        let original = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &scenario.path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let dead_validator = scenario.remote.bucket.etag("a.txt");
        let proven = OrdinaryObject {
            size: scenario.object.size,
            validator: dead_validator.clone(),
        };
        let mut overlay = frozen_overlay(
            &scenario.path,
            scenario.object.size,
            scenario.object.sha256,
            dead_validator.clone(),
        );

        // The peer settles the old operation onto A before the stale worker's
        // installation. A is the same representation and deliberately keeps
        // exactly the strong ETag the stale worker captured, so the destination
        // guard alone would accept its B repair; only agreement freshness can
        // prevent that repair from overwriting the peer's newer decision.
        let peer = device_fixture(scenario.fixture.workspace, scenario.fixture.root_item).await;
        let peer_work = ordinary_agreement::load(
            &peer.account,
            &scenario.remote,
            peer.connection,
            &binding(&peer),
            &scenario.path,
            &scenario.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let peer_ctx = context(
            &peer,
            &scenario.remote,
            &scenario.scheduler,
            &scenario.cancel,
            true,
        );
        settle_adopted(
            &peer_ctx,
            &scenario.path,
            &peer_work,
            &scenario.item,
            scenario.object.size,
            scenario.object.sha256,
            &dead_validator,
        )
        .await
        .unwrap();
        let peer_settled = scenario
            .remote
            .read_sync_record(&scenario.path, &scenario.cancel)
            .await
            .unwrap()
            .unwrap();
        let peer_record = hfdrive_core::path_agreement::from_bytes(&peer_settled.bytes).unwrap();
        assert!(peer_record.revision > original.record.revision);
        assert!(peer_record.pending.is_none());
        assert_eq!(scenario.remote.bucket.etag("a.txt"), dead_validator);

        repair_superseded_write(
            &ctx,
            &scenario.path,
            &original,
            &repair,
            &proven,
            &scenario.object.sha256,
            &mut overlay,
        )
        .await
        .unwrap();

        assert!(overlay.drift > 0);
        assert_eq!(scenario.remote.bucket.bytes_of("a.txt").unwrap(), b"old A");
        assert!(
            scenario.remote.bucket.writes().is_empty(),
            "the stale repair never dispatches over the peer's restored A"
        );
        let shared = scenario
            .remote
            .read_sync_record(&scenario.path, &scenario.cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.bytes, peer_settled.bytes);
        scenario.fixture.state.close().await.unwrap();
        peer.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Adoption: populated buckets, unchanged validators, both directions
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn populated_adoption_preserves_unchanged_ordinary_objects() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        remote.bucket.put("photos/cat.jpg", b"meow");
        remote.bucket.put("photos/фото café #1%.txt", b"hi!");
        remote.bucket.put("Empty/.empty", b"");
        remote.bucket.put(".hfdrive/HEAD", b"managed");

        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();

        assert!(overlay.complete_inventory);
        assert!(overlay.conflicts.is_empty());
        // The managed control key never joins the ordinary tree; nested
        // dot-folders do; literal Unicode, spaces, `%` and `#` survive.
        assert_eq!(overlay.versions.len(), 3);
        assert_eq!(
            overlay.adopted.get(&path("photos/cat.jpg")).unwrap(),
            &(4, Sha256Digest::of(b"meow"))
        );
        assert!(
            overlay
                .adopted
                .contains_key(&path("photos/фото café #1%.txt"))
        );
        assert!(overlay.adopted.contains_key(&path("Empty/.empty")));
        // A zero-byte object is a real content version.
        assert!(
            overlay
                .versions
                .iter()
                .any(|version| version.object.size == 0
                    && version.object.sha256 == Sha256Digest::of(b""))
        );
        // Parent directory operations come before their file operation.
        let dir_index = overlay
            .ops
            .iter()
            .position(|op| op.record.name == "photos")
            .unwrap();
        let file_index = overlay
            .ops
            .iter()
            .position(|op| op.record.name == "cat.jpg")
            .unwrap();
        assert!(
            dir_index < file_index,
            "created parents are emitted before their file"
        );
        // Adoption never writes, moves or PUTs a user key.
        for line in remote.bucket.writes() {
            assert!(line.starts_with("entry .hfdrive/sync/entries/"), "{line}");
        }

        // The catalog commit of the overlay settles the adoption with the
        // object's exact strong validator.
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        let second = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(second.ops.is_empty());
        let record = agreement(&fixture, &path("photos/cat.jpg")).await.unwrap();
        assert!(record.pending.is_none());
        match record.agreed {
            AgreedState::Present(content) => {
                assert_eq!(content.size, 4);
                assert_eq!(content.sha256, Sha256Digest::of(b"meow"));
                assert_eq!(content.validator, remote.bucket.etag("photos/cat.jpg"));
            }
            other => panic!("expected agreed present, got {other:?}"),
        }

        // A converged pass touches nothing: unchanged objects keep their
        // exact key, bytes and validators.
        let writes = remote.bucket.writes().len();
        let etag = remote.bucket.etag("photos/cat.jpg");
        let third = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(third.ops.is_empty());
        assert_eq!(third.drift, 0);
        assert_eq!(remote.bucket.writes().len(), writes);
        assert_eq!(remote.bucket.etag("photos/cat.jpg"), etag);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn hub_edits_reimport_changed_content_under_the_existing_identity() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/report.txt", b"old!").await;
        let item_id = {
            let paths =
                crate::sync::ordinary::catalog_paths(&committed, fixture.root_item).unwrap();
            paths.get(&path("docs/report.txt")).unwrap().item_id
        };

        // A Hub-side edit through another client (same size, different bytes).
        remote.bucket.put("docs/report.txt", b"new!");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(overlay.ops.len(), 1, "exactly one content delta");
        let op = &overlay.ops[0];
        assert_eq!(
            op.record.item_id, item_id,
            "the existing path identity is reused"
        );
        let version = &overlay.versions[0];
        assert_eq!(version.object.sha256, Sha256Digest::of(b"new!"));
        // The change is a pending adoption with its durable identity before
        // its effects.
        let record = agreement(&fixture, &path("docs/report.txt")).await.unwrap();
        assert!(matches!(
            record.pending,
            Some(PendingTransition {
                kind: TransitionKind::Adopt,
                ..
            })
        ));
        fixture.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Publication: Explorer -> Hub, guards, lost responses
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn explorer_to_hub_publishes_with_guarded_creates() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        let report = seed_payload(&remote.bucket, b"hello");
        let marker = seed_payload(&remote.bucket, b"");
        let report_version = VersionId::new();
        let marker_version = VersionId::new();
        let report_op = OperationId::new();
        let marker_op = OperationId::new();
        let docs_id = ItemId::new();
        let empty_id = ItemId::new();
        let directory = |item_id: ItemId, parent: ItemId, name: &str, op: OperationId| ItemRecord {
            item_id,
            parent_id: Some(parent),
            name: name.to_owned(),
            kind: ItemKind::Directory,
            item_revision: op,
            content_version_id: None,
            deleted: false,
            content_operation: op,
            location_operation: op,
            deletion_operation: None,
        };
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: directory(docs_id, fixture.root_item, "docs", report_op),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        docs_id,
                        "report.txt",
                        report_version,
                        report_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: directory(empty_id, fixture.root_item, "Empty", marker_op),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        empty_id,
                        ".empty",
                        marker_version,
                        marker_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(report_version, report, "report.txt"),
                planned_version(marker_version, marker, ".empty"),
            ],
        );
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 2);
        assert_eq!(publication.manual, 0);
        assert_eq!(publication.unlanded, 0);
        assert_eq!(remote.bucket.bytes_of("docs/report.txt").unwrap(), b"hello");
        assert_eq!(remote.bucket.bytes_of("Empty/.empty").unwrap(), b"");
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&"ordinary docs/report.txt create".to_owned()),
            "{writes:?}"
        );
        assert!(
            writes.contains(&"ordinary Empty/.empty create".to_owned()),
            "{writes:?}"
        );
        // The pending publish carries the exact content identity before its
        // effects and settles against the destination validator.
        let record = agreement(&fixture, &path("docs/report.txt")).await.unwrap();
        match record.pending {
            Some(pending) => {
                assert_eq!(pending.kind, TransitionKind::Publish);
                assert_eq!(
                    pending.desired,
                    DesiredState::Content {
                        size: 5,
                        sha256: Sha256Digest::of(b"hello")
                    }
                );
            }
            other => panic!("expected a pending publish, got {other:?}"),
        }
        let committed = apply_ops(&root, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let record = agreement(&fixture, &path("Empty/.empty")).await.unwrap();
        assert!(record.pending.is_none());
        match record.agreed {
            AgreedState::Present(content) => {
                assert_eq!(content.size, 0);
                assert_eq!(content.validator, remote.bucket.etag("Empty/.empty"));
            }
            other => panic!("expected agreed present, got {other:?}"),
        }
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn deferred_local_capture_blocks_the_ordinary_write() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let item = ItemId::new();
        let version = VersionId::new();
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item, fixture.root_item, "report.txt", version, operation),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(
                version,
                seed_payload(&remote.bucket, b"local bytes"),
                "report.txt",
            )],
        );
        remote.bucket.put("report.txt", b"remote bytes");
        let mut overlay = OrdinaryOverlay::default();
        overlay.deferred.insert(item);
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(
            remote.bucket.bytes_of("report.txt").unwrap(),
            b"remote bytes"
        );
        assert!(
            !remote
                .bucket
                .writes()
                .iter()
                .any(|line| line.contains("ordinary report.txt")),
            "the deferred local capture must not overwrite the remote object"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn local_edits_replace_under_the_planning_captured_validator() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/report.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item_id = state_at(&committed, fixture.root_item, "docs/report.txt").item_id;
        let old_etag = remote.bucket.etag("docs/report.txt");

        let object = seed_payload(&remote.bucket, b"hello world");
        let upload = object.key.upload_id();
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "report.txt")],
        );
        // The item's direct stable capture is still staged: its flushed file
        // is the write source and nothing is re-materialized from retained
        // bytes.
        let capture = staged_source(&fixture, upload, b"hello world");
        let mut captured = BTreeMap::new();
        captured.insert(upload, capture);
        // The replacement is guarded by exactly the destination validator
        // frozen into the plan at planning time (the object's last agreed
        // strong validator) — never a fresh observation and never a
        // freshly loaded write-time agreement.
        let guard_overlay = frozen_overlay(
            &path("docs/report.txt"),
            4,
            Sha256Digest::of(b"old!"),
            old_etag.clone(),
        );
        let snapshots_before = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap()
            .len();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert_eq!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .len(),
            snapshots_before,
            "the direct stable capture is reused; nothing is re-staged"
        );
        // The replacement is guarded by exactly the destination validator
        // captured while planning (the object's last agreed strong
        // validator) — never a fresh observation.
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&format!("ordinary docs/report.txt replace:{old_etag}")),
            "{writes:?}"
        );
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"hello world"
        );
        fixture.state.close().await.unwrap();
    }

    /// A destination that changes between collection and publication is
    /// never overwritten: the write carries the validator captured while
    /// planning, loses its race against the intervening Hub edit, and both
    /// versions survive while the mismatch forces a re-plan.
    #[tokio::test]
    async fn destination_changed_between_collection_and_publication_is_never_overwritten() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/report.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item_id = state_at(&committed, fixture.root_item, "docs/report.txt").item_id;

        // The planning pass captures the destination validator the local
        // edit's replacement will be guarded by.
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            overlay.ops.is_empty(),
            "the settled object needs no catalog delta"
        );
        let planning_etag = remote.bucket.etag("docs/report.txt");
        assert!(
            overlay.guards.contains_key(&path("docs/report.txt")),
            "collection must capture the destination guard for planning"
        );

        // A Hub-side edit lands at the very same key between collection and
        // publication.
        remote.bucket.put("docs/report.txt", b"hub edit");
        let hub_etag = remote.bucket.etag("docs/report.txt");
        assert_ne!(hub_etag, planning_etag);

        let object = seed_payload(&remote.bucket, b"hello world");
        let upload = object.key.upload_id();
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "report.txt")],
        );
        let capture = staged_source(&fixture, upload, b"hello world");
        let mut captured = BTreeMap::new();
        captured.insert(upload, capture);
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();

        // The write carries the planning-captured validator and loses its
        // race: the Hub edit is never overwritten and our content never
        // lands under a re-observed ETag.
        assert_eq!(publication.written, 0);
        assert_eq!(publication.unlanded, 1);
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"hub edit",
            "an intervening Hub edit is never overwritten"
        );
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&format!("ordinary docs/report.txt replace:{planning_etag}")),
            "the write must carry the planning-captured validator, got {writes:?}"
        );
        assert!(
            !writes
                .iter()
                .any(|line| line.contains(&format!("replace:{hub_etag}"))),
            "a freshly observed ETag must never authorize the write, got {writes:?}"
        );

        // Both versions are preserved and the mismatch forces a re-plan: the
        // Hub bytes stay at the key, our content stays retained as the
        // pending transition's guarded candidate, and the failure is surfaced
        // at the exact path.
        assert_eq!(publication.conflicts.len(), 1);
        assert_eq!(publication.conflicts[0].key, "docs/report.txt");
        let record = agreement(&fixture, &path("docs/report.txt")).await.unwrap();
        let pending = record
            .pending
            .expect("the blocked publication stays pending");
        assert_eq!(
            pending.desired,
            DesiredState::Content {
                size: 11,
                sha256: Sha256Digest::of(b"hello world")
            }
        );
        let candidate = pending
            .evidence
            .candidate
            .expect("our content stays retained");
        assert_eq!(candidate.upload_id, Some(upload));
        let guard = pending
            .evidence
            .destination
            .expect("the guard evidence is recorded");
        assert_eq!(
            guard.validator, planning_etag,
            "the transition keeps its planning guard evidence"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn renames_publish_the_new_name_then_request_manual_cleanup() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let item_id = item.item_id;
        let version = item.content_version_id.unwrap();

        // The move keeps its content version: the retained bytes publish the
        // safe new name first.
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id,
                    parent_id: Some(docs_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: Some(version),
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(version, object, "new.txt")],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert!(
            remote
                .bucket
                .writes()
                .contains(&"ordinary docs/new.txt create".to_owned())
        );
        assert_eq!(publication.manual, 1);
        // The old name's cleanup cannot be guarded: exact manual action, the
        // bytes stay untouched.
        let record = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        // The exact instruction renders from the record's structured paths;
        // the stored marker never embeds them (so any valid long path fits).
        let rendered =
            crate::sync::ordinary_work::manual_instruction(&record).expect("an exact instruction");
        assert!(rendered.contains("docs/old.txt"), "{rendered}");
        assert!(rendered.contains("docs/new.txt"), "{rendered}");
        let pending = record.pending.expect("a recorded cleanup transition");
        assert_eq!(pending.kind, TransitionKind::RenameCleanup);
        assert_eq!(
            pending.desired,
            DesiredState::RenameCleanup {
                destination: path("docs/new.txt")
            }
        );
        let action = pending
            .manual_action
            .expect("an exact manual action marker");
        assert_eq!(action, crate::sync::ordinary_work::MANUAL_REMOVE_OLD_NAME);
        assert!(
            remote.bucket.bytes_of("docs/old.txt").is_some(),
            "old bytes are untouched"
        );
        // Replaying the same publication recognizes the exact rename cleanup
        // already installed by another round/device; it does not CAS or block
        // HEAD on its own durable obligation.
        let final_state = ItemState::from_record(
            &plan.remote_ops[0].record,
            Some(Sha256Digest::of(b"old!")),
            Some(4),
        )
        .unwrap();
        let final_by_item = BTreeMap::from([(item_id, (path("docs/new.txt"), final_state))]);
        let shared_before = remote
            .read_sync_record(&path("docs/old.txt"), &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let mut matched = OrdinaryPublication::default();
        cleanup_path(
            &ctx,
            &path("docs/old.txt"),
            &item,
            &final_by_item,
            &mut matched,
        )
        .await
        .unwrap();
        assert_eq!(matched.manual, 1);
        assert_eq!(matched.cleanup_unlanded, 0);
        let shared_after = remote
            .read_sync_record(&path("docs/old.txt"), &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_after);
        // An unchanged old name awaiting removal is never re-imported and
        // never reported up to date.
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let suppressed = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            suppressed.ops.is_empty(),
            "the unchanged old name is not re-imported"
        );
        assert!(suppressed.drift >= 1);
        let pending_rows = fixture
            .account
            .list_pending_path_agreements(fixture.connection, 200)
            .await
            .unwrap();
        assert!(
            pending_rows
                .iter()
                .any(|row| row.row.path == path("docs/old.txt"))
        );

        // A direct observation of the user's removal settles the deletion.
        remote.bucket.direct_delete("docs/old.txt");
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let record = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        assert!(record.pending.is_none());
        assert!(matches!(record.agreed, AgreedState::Deleted(_)));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn changed_cleanup_target_is_adopted_even_at_the_same_size() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();

        // The old name holds different bytes of the same length: new content,
        // adopted — never suppressed on size alone.
        remote.bucket.put("docs/old.txt", b"new!");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("docs/old.txt")).unwrap(),
            &(4, Sha256Digest::of(b"new!")),
            "the changed cleanup target is adopted as fresh content"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn deletes_record_manual_actions_and_settle_after_user_removal() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/gone.txt", b"bye!").await;
        let item = state_at(&committed, fixture.root_item, "docs/gone.txt");
        let op = OperationId::new();
        let tombstone = ItemRecord {
            deleted: true,
            deletion_operation: Some(op),
            item_revision: op,
            ..item.to_record()
        };
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: tombstone,
                change: ChangeKind::Deletion,
                old_revision: None,
            }],
            vec![],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);
        // There is no delete surface: the ordinary bytes are untouched and no
        // user key was written.
        assert!(
            remote
                .bucket
                .writes()
                .iter()
                .all(|line| !line.contains("docs/gone.txt"))
        );
        assert_eq!(remote.bucket.bytes_of("docs/gone.txt").unwrap(), b"bye!");
        let record = agreement(&fixture, &path("docs/gone.txt")).await.unwrap();
        // The exact instruction renders from the record's structured path;
        // the stored marker never embeds it.
        let rendered =
            crate::sync::ordinary_work::manual_instruction(&record).expect("an exact instruction");
        assert!(
            rendered.contains("Delete docs/gone.txt in the Hub"),
            "{rendered}"
        );
        let pending = record.pending.expect("a recorded delete transition");
        assert_eq!(pending.kind, TransitionKind::Delete);
        assert_eq!(pending.desired, DesiredState::Deleted);
        let action = pending
            .manual_action
            .expect("an exact manual action marker");
        assert_eq!(action, crate::sync::ordinary_work::MANUAL_DELETE_PATH);

        // The unchanged target is never re-imported and stays pending (never
        // up to date) until the user removes it.
        let suppressed = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(suppressed.ops.is_empty());
        let pending_rows = fixture
            .account
            .list_pending_path_agreements(fixture.connection, 200)
            .await
            .unwrap();
        assert!(
            pending_rows
                .iter()
                .any(|row| row.row.path == path("docs/gone.txt"))
        );

        remote.bucket.direct_delete("docs/gone.txt");
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let record = agreement(&fixture, &path("docs/gone.txt")).await.unwrap();
        assert!(record.pending.is_none());
        assert!(matches!(record.agreed, AgreedState::Deleted(_)));
        fixture.state.close().await.unwrap();
    }

    /// The exact manual Hub actions of the durable rows are counted on every
    /// round and every read-only pass — the request outlives the round that
    /// made it and is never hidden from a read-only device — and the count
    /// falls in the round whose direct observation settles the removal.
    #[tokio::test]
    async fn manual_actions_persist_across_rounds_and_read_only_passes() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/gone.txt", b"bye!").await;
        let item = state_at(&committed, fixture.root_item, "docs/gone.txt");
        let version = item.content_version_id.unwrap();
        // The committed version record binds the digest to the content
        // identity the service reports, so the read-only revalidation below
        // can re-prove the removal's exact source bytes.
        let object = seed_payload(&remote.bucket, b"bye!");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            version,
            &object,
            "docs/gone.txt",
        );
        let op = OperationId::new();
        let tombstone = ItemRecord {
            deleted: true,
            deletion_operation: Some(op),
            item_revision: op,
            ..item.to_record()
        };
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: tombstone,
                change: ChangeKind::Deletion,
                old_revision: None,
            }],
            vec![],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);

        // A second, disjoint manual action must be counted separately; taking
        // the maximum of the two per-pass counts would hide one as drift.
        let committed_two = adopt(&fixture, &ctx, &remote, &root, "docs/gone2.txt", b"bye2!").await;
        let item_two = state_at(&committed_two, fixture.root_item, "docs/gone2.txt");
        let version_two = item_two.content_version_id.unwrap();
        let object_two = seed_payload(&remote.bucket, b"bye2!");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            version_two,
            &object_two,
            "docs/gone2.txt",
        );
        let op_two = OperationId::new();
        let tombstone_two = ItemRecord {
            deleted: true,
            deletion_operation: Some(op_two),
            item_revision: op_two,
            ..item_two.to_record()
        };
        let plan_two = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: tombstone_two,
                change: ChangeKind::Deletion,
                old_revision: None,
            }],
            vec![],
        );
        let publication_two = publish_ordinary(
            &ctx,
            &committed_two,
            &plan_two.remote_ops,
            &plan_two.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication_two.manual, 1);
        assert_eq!(
            manual_action_rows(&fixture.account, fixture.connection)
                .await
                .unwrap(),
            2,
            "disjoint manual actions are counted separately"
        );
        // Replaying the same deletion before HEAD commit is the same manual
        // action, not new non-manual drift.
        let replay = publish_ordinary(
            &ctx,
            &committed_two,
            &plan_two.remote_ops,
            &plan_two.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(replay.manual, 1);
        assert_eq!(
            replay.drift, 0,
            "an already-installed manual action adds no phantom drift"
        );

        // The durable rows carry both actions: every later round counts them
        // and never claims the removals current.
        let second = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            second.manual, 2,
            "both requests outlive the rounds that made them"
        );
        assert!(second.drift >= 1, "the removal is never claimed current");

        // A read-only pass observes the same durable rows with zero writes.
        let read_only = context(&fixture, &remote, &scheduler, &cancel, false);
        let observed = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(
            observed.manual, 2,
            "read-only passes keep both actions visible"
        );
        assert!(observed.ops.is_empty());

        // The user removes the first object: only its action settles.
        remote.bucket.direct_delete("docs/gone.txt");
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(settle.manual, 1, "one removal settles one action");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn listing_gaps_never_delete_but_direct_deletions_settle() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "photos/cat.jpg", b"meow").await;

        // A gap in the listing is never a deletion: the key is still there.
        remote.bucket.hide("photos/cat.jpg");
        let gap = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(gap.ops.is_empty(), "a listing gap never deletes anything");
        let record = agreement(&fixture, &path("photos/cat.jpg")).await.unwrap();
        assert!(matches!(record.agreed, AgreedState::Present(_)));

        // A direct observation of the removal plus the live catalog item
        // establishes the Hub-side deletion.
        remote.bucket.direct_delete("photos/cat.jpg");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(overlay.ops.len(), 1);
        assert!(overlay.ops[0].record.deleted);
        let record = agreement(&fixture, &path("photos/cat.jpg")).await.unwrap();
        let pending = record.pending.expect("a recorded delete transition");
        assert_eq!(pending.kind, TransitionKind::Delete);
        assert!(
            pending.manual_action.is_none(),
            "a Hub-side deletion needs no manual action"
        );
        // The committed tombstone settles it.
        let committed = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let record = agreement(&fixture, &path("photos/cat.jpg")).await.unwrap();
        assert!(record.pending.is_none());
        assert!(matches!(record.agreed, AgreedState::Deleted(_)));
        fixture.state.close().await.unwrap();
    }

    /// A second-page listing failure returns partial inventory. A first page
    /// holding only managed control objects steps no candidate and never
    /// increments drift — zero known drift over pages the walk never
    /// returned is not a synced tree — so the walk reports itself incomplete
    /// and invents nothing: no adoption, no tombstone and no write. The
    /// controller keeps that incompleteness in its health projection until a
    /// complete pass succeeds.
    #[tokio::test]
    async fn a_control_only_first_page_with_a_listing_failure_reports_partial_inventory() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        // The fake pages two keys at a time: page one carries exactly the
        // managed control keys, and the ordinary files behind them are never
        // returned by the failing follow-up pages.
        remote.bucket.put(".hfdrive/HEAD", b"managed");
        remote.bucket.put(".hfdrive/sync/entries/0000.json", b"{}");
        remote.bucket.put("a.txt", b"left unknown");
        remote.bucket.put("b.txt", b"also left unknown");
        remote.bucket.fail_listing_after_first_page();

        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();

        assert!(
            !overlay.complete_inventory,
            "the pages behind the failed one stay unknown"
        );
        assert_eq!(
            overlay.drift, 0,
            "a gap in an incomplete listing is never a known change"
        );
        assert!(
            overlay.ops.is_empty() && overlay.adopted.is_empty() && overlay.conflicts.is_empty()
        );
        assert!(overlay.versions.is_empty() && overlay.guards.is_empty());
        assert!(
            remote.bucket.writes().is_empty(),
            "a partial pass writes nothing"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn a_control_only_first_page_never_acknowledges_page_two_cancellation() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        remote.bucket.put(".hfdrive/HEAD", b"managed");
        remote.bucket.put(".hfdrive/sync/entries/0000.json", b"{}");
        remote.bucket.put("a.txt", b"unknown");
        remote.bucket.put("b.txt", b"also unknown");
        remote.bucket.cancel_listing_after_first_page();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        let error = collect_ordinary(&ctx, &root).await.unwrap_err();
        assert!(matches!(
            error,
            OrdinaryError::Remote(RemoteError::Cancelled)
        ));
        assert!(
            fixture
                .account
                .list_path_agreements(fixture.connection, None, 200)
                .await
                .unwrap()
                .is_empty(),
            "the cancelled refresh has no acknowledged path observation"
        );
        assert!(remote.bucket.writes().is_empty());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn interrupted_adoptions_resume_the_same_identity_without_duplicates() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"XXXX");
        let first = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(first.versions.len(), 1);
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        let operation = record.pending.as_ref().unwrap().operation_id;
        let version = first.versions[0].version_id;

        // Interrupted before the commit: the same durable operation identity
        // and version re-emit, and the payload is never retained twice.
        let second = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(second.ops.len(), 1);
        assert_eq!(second.ops[0].record.item_revision, operation);
        assert_eq!(second.versions[0].version_id, version);
        assert_eq!(
            remote.bucket.payloads.lock().unwrap().len(),
            1,
            "no duplicate import"
        );

        // The content changed under the interrupted transition (same size):
        // fresh upload and version identities for the changed bytes.
        remote.bucket.put("a.txt", b"YYYY");
        let third = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(third.versions.len(), 1);
        assert_ne!(
            third.versions[0].version_id, version,
            "changed content mints fresh identities"
        );
        assert_eq!(third.versions[0].object.sha256, Sha256Digest::of(b"YYYY"));
        assert_eq!(remote.bucket.payloads.lock().unwrap().len(), 2);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn two_devices_converge_without_duplicate_imports() {
        // Two devices, two durable states, one workspace binding and one
        // shared bucket.
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(fixture_a.root_item)]);
        let root_b = view(vec![root_state(fixture_b.root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);
        remote.bucket.put("shared.txt", b"ours");

        // Device A imports and records its pending adoption.
        let overlay_a = collect_ordinary(&ctx_a, &root_a).await.unwrap();
        assert_eq!(overlay_a.versions.len(), 1);
        assert_eq!(remote.bucket.payloads.lock().unwrap().len(), 1);

        // Device B observes A's in-flight transition and never duplicates it.
        let overlay_b = collect_ordinary(&ctx_b, &root_b).await.unwrap();
        assert!(
            overlay_b.ops.is_empty(),
            "another device's staged work is never duplicated"
        );
        assert!(overlay_b.drift >= 1);
        assert_eq!(remote.bucket.payloads.lock().unwrap().len(), 1);

        // A's commit settles the shared record; B converges on it without
        // re-importing (mirrors refresh from the shared record first).
        let committed_a = apply_ops(&root_a, &overlay_a.ops, &overlay_a.versions).unwrap();
        let settle_a = collect_ordinary(&ctx_a, &committed_a).await.unwrap();
        assert!(settle_a.ops.is_empty());
        let committed_b = apply_ops(&root_b, &overlay_a.ops, &overlay_a.versions).unwrap();
        let settle_b = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        assert!(settle_b.ops.is_empty());
        assert_eq!(
            settle_b.drift, 0,
            "device B converged without duplicate imports"
        );
        assert_eq!(remote.bucket.payloads.lock().unwrap().len(), 1);
        let record_b = agreement(&fixture_b, &path("shared.txt")).await.unwrap();
        assert!(record_b.pending.is_none());
        assert!(matches!(record_b.agreed, AgreedState::Present(_)));
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn lost_write_responses_settle_by_destination_bytes() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        let object = seed_payload(&remote.bucket, b"landed");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), fixture.root_item, "x.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "x.txt")],
        );
        // The effect lands but its answer is lost: the destination bytes
        // prove it and nothing is replayed blindly.
        remote.bucket.lose_next();
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert_eq!(publication.unlanded, 0);
        assert_eq!(remote.bucket.bytes_of("x.txt").unwrap(), b"landed");

        // The answer is lost and the write did NOT land: the work is blocked
        // (never an unguarded retry) and the destination is untouched.
        let object = seed_payload(&remote.bucket, b"never");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), fixture.root_item, "y.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "y.txt")],
        );
        remote.bucket.drop_next();
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert!(remote.bucket.bytes_of("y.txt").is_none());

        // The guard loses its race: both versions survive and the exact path
        // is surfaced as the remaining issue.
        let object = seed_payload(&remote.bucket, b"raced");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), fixture.root_item, "z.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "z.txt")],
        );
        remote.bucket.race_next();
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(publication.conflicts.len(), 1);
        assert_eq!(publication.conflicts[0].key, "z.txt");
        assert!(remote.bucket.bytes_of("z.txt").is_none());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn empty_folders_survive_their_last_child_and_markers_are_not_objects() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        remote.bucket.put("Empty/.empty", b"");
        remote.bucket.put("Empty/notes.txt", b"n");
        remote.bucket.seed_directory("Empty/");
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        // The directory listing marker is structure, never an object.
        assert_eq!(overlay.versions.len(), 2);
        assert_eq!(overlay.ops.len(), 3, "one directory plus two files");
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        collect_ordinary(&ctx, &committed).await.unwrap();
        let empty_dir = state_at(&committed, fixture.root_item, "Empty");
        assert_eq!(empty_dir.kind, ItemKind::Directory);

        // Removing the last ordinary children tombstones exactly the files:
        // the catalog-only empty directory survives.
        remote.bucket.direct_delete("Empty/.empty");
        remote.bucket.direct_delete("Empty/notes.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(overlay.ops.len(), 2);
        assert!(
            overlay
                .ops
                .iter()
                .all(|op| op.record.kind == ItemKind::File && op.record.deleted)
        );
        let after = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let empty_dir = state_at(&after, fixture.root_item, "Empty");
        assert_eq!(empty_dir.kind, ItemKind::Directory);
        assert!(
            !empty_dir.deleted,
            "the catalog-only empty directory survives"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn historical_restore_publishes_retained_bytes_with_restore_kind() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/report.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item = state_at(&committed, fixture.root_item, "docs/report.txt");

        let restored = seed_payload(&remote.bucket, b"history");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, restored, "report.txt")],
        );
        let mut restores = BTreeSet::new();
        restores.insert(item.item_id);
        // The replacement is authorized by the destination validator frozen
        // into the plan, not by any write-time agreement.
        let guard_overlay = frozen_overlay(
            &path("docs/report.txt"),
            4,
            Sha256Digest::of(b"old!"),
            remote.bucket.etag("docs/report.txt"),
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &restores,
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"history"
        );
        let record = agreement(&fixture, &path("docs/report.txt")).await.unwrap();
        let pending = record.pending.expect("a recorded restore transition");
        assert_eq!(pending.kind, TransitionKind::Restore);
        assert_eq!(
            pending.desired,
            DesiredState::Content {
                size: 7,
                sha256: Sha256Digest::of(b"history")
            }
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_connections_observe_but_never_mutate() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        remote.bucket.put("unmanaged.txt", b"drift");
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, false);
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(
            overlay.ops.is_empty(),
            "read-only rounds never plan remote mutations"
        );
        assert!(
            overlay.drift >= 1,
            "uncommitted ordinary drift stays pending"
        );
        let publication = publish_ordinary(
            &ctx,
            &root,
            &[],
            &[],
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 0);
        assert!(
            remote.bucket.writes().is_empty(),
            "zero mutations on read-only connections"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn conflict_winners_at_adopted_paths_still_replace() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("photos/cat.jpg", b"hub!");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("photos/cat.jpg")).unwrap(),
            &(4, Sha256Digest::of(b"hub!"))
        );
        let item_id = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "cat.jpg")
            .expect("the adopted file")
            .record
            .item_id;
        let photos_dir = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "photos")
            .expect("the adopted parent directory")
            .record
            .item_id;

        // The adopted overlay is committed (content "hub!" at the path); the
        // plan's final content at the adopted path is the local conflict
        // winner: the adopted skip applies only to the adopted bytes, so the
        // key is still published under a guarded replace.
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        let local = seed_payload(&remote.bucket, b"mine");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item_id, photos_dir, "cat.jpg", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, local, "cat.jpg")],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.written, 1,
            "a local conflict winner is never skipped"
        );
        assert_eq!(remote.bucket.bytes_of("photos/cat.jpg").unwrap(), b"mine");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn superseded_transitions_never_settle_on_size_alone() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"AAAA").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // Our publish intends BBBB at a.txt while the very same bytes are
        // already safe at b.txt (a preserved conflict copy).
        let b_item = file_record(
            ItemId::new(),
            fixture.root_item,
            "b.txt",
            VersionId::new(),
            OperationId::new(),
        );
        let b_state = file_state(&b_item, Sha256Digest::of(b"BBBB"), 4);
        let mut with_copy = apply_ops(&committed, &[], &[]).unwrap();
        with_copy = view(with_copy.iter().cloned().chain([b_state]).collect());

        let object = seed_payload(&remote.bucket, b"BBBB");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, fixture.root_item, "a.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "a.txt")],
        );
        // The replacement carries the validator frozen into the plan.
        let guard_overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"AAAA"),
            remote.bucket.etag("a.txt"),
        );
        publish_ordinary(
            &ctx,
            &with_copy,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"BBBB");

        // A third party replaces a.txt with same-size different bytes before
        // the commit. The transition's own bytes are safe elsewhere, but the
        // destination is hash-verified before anything settles: size alone
        // never settles and the observed content is preserved.
        remote.bucket.put("a.txt", b"CCCC");
        let overlay = collect_ordinary(&ctx, &with_copy).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")).unwrap(),
            &(4, Sha256Digest::of(b"CCCC")),
            "different bytes of the same size are adopted, never settled"
        );
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        assert!(
            record.pending.is_some(),
            "the superseding content keeps the path pending"
        );
        assert!(
            !matches!(record.agreed, AgreedState::Present(content) if content.sha256 == Sha256Digest::of(b"BBBB")),
            "a size-only match never settles the record"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn interrupted_deletions_reemit_the_same_tombstone_identity() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/gone.txt", b"bye!").await;

        // A Hub-side deletion is confirmed directly while the committed
        // catalog still has the item: the tombstone is planned under the
        // pending transition's durable operation identity.
        remote.bucket.direct_delete("docs/gone.txt");
        let first = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(first.ops.len(), 1);
        let operation = first.ops[0]
            .record
            .deletion_operation
            .expect("a tombstone operation");
        // Interrupted before the commit: the confirmed absence re-emits the
        // exact same tombstone identity instead of minting a fresh one.
        let second = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(second.ops.len(), 1);
        assert!(second.ops[0].record.deleted);
        assert_eq!(second.ops[0].record.deletion_operation, Some(operation));
        assert_eq!(
            agreement(&fixture, &path("docs/gone.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .operation_id,
            operation
        );
        fixture.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Release review regressions: frozen authority, staged-work binding,
    // matched validators, batch cleanup scoping, proven renames, retain
    // isolation and classified file entries
    // -----------------------------------------------------------------------

    /// A two-device interleaving: an agreement loaded at write time must
    /// never authorize replacing another device's intervening Hub upload.
    /// Replacement authority is frozen into the plan or bound to the exact
    /// resumed transition; with neither, the write can only create.
    #[tokio::test]
    async fn write_time_agreements_never_replace_another_devices_intervening_upload() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);
        remote.bucket.put("docs/report.txt", b"old!");

        // Both devices converge on the settled file.
        let overlay_a = collect_ordinary(&ctx_a, &root_a).await.unwrap();
        let committed_a = apply_ops(&root_a, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_a, &committed_a)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let committed_b = apply_ops(&root_b, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b)
                .await
                .unwrap()
                .ops
                .is_empty()
        );

        // Device A plans a local edit.
        let item = state_at(&committed_a, root_item, "docs/report.txt");
        let docs_id = state_at(&committed_a, root_item, "docs").item_id;
        let old_etag = remote.bucket.etag("docs/report.txt");
        let object = seed_payload(&remote.bucket, b"ours!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "report.txt")],
        );

        // Before A publishes, device B uploads a newer version through the
        // Hub and settles it: the agreement A loads at write time now names
        // B's upload.
        remote.bucket.put("docs/report.txt", b"theirs");
        let overlay_b = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        assert_eq!(
            overlay_b.adopted.get(&path("docs/report.txt")).unwrap(),
            &(6, Sha256Digest::of(b"theirs"))
        );
        let committed_b2 = apply_ops(&committed_b, &overlay_b.ops, &overlay_b.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b2)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let theirs_etag = remote.bucket.etag("docs/report.txt");

        // A publishes with no frozen capture for the path: the write may only
        // create. No write-time agreement authorizes a replacement.
        let publication = publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"theirs",
            "device B's intervening upload is never replaced"
        );
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&"ordinary docs/report.txt create".to_owned()),
            "{writes:?}"
        );
        assert!(
            !writes
                .iter()
                .any(|line| line.starts_with("ordinary docs/report.txt replace:")),
            "no write-time agreement authorizes a replace, got {writes:?}"
        );

        // With the planning-frozen capture the write carries exactly that
        // guard — and still never replaces B's upload.
        let overlay = frozen_overlay(
            &path("docs/report.txt"),
            4,
            Sha256Digest::of(b"old!"),
            old_etag.clone(),
        );
        let publication = publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"theirs"
        );
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&format!("ordinary docs/report.txt replace:{old_etag}")),
            "{writes:?}"
        );
        assert!(
            !writes.contains(&format!("ordinary docs/report.txt replace:{theirs_etag}")),
            "a freshly loaded agreement never authorizes the write, got {writes:?}"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// Preexisting settled staging never re-emits under a newer adoption:
    /// resumed staging must be bound to the exact pending operation (and
    /// match its recorded candidate) before its object is ever re-emitted.
    #[tokio::test]
    async fn settled_staging_never_reemits_under_a_newer_adoption() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);

        // Device A adopts and settles a.txt; its settled staging evidence
        // (bound to its own settled operation) remains in its mirror.
        remote.bucket.put("a.txt", b"XXXX");
        let overlay_a = collect_ordinary(&ctx_a, &root_a).await.unwrap();
        let committed_a = apply_ops(&root_a, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_a, &committed_a)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let committed_b = apply_ops(&root_b, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b)
                .await
                .unwrap()
                .ops
                .is_empty()
        );

        // Device B adopts newer content at the same path, in flight.
        remote.bucket.put("a.txt", b"YYYY");
        let overlay_b = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        assert_eq!(
            overlay_b.adopted.get(&path("a.txt")).unwrap(),
            &(4, Sha256Digest::of(b"YYYY"))
        );
        let record_b = agreement(&fixture_b, &path("a.txt")).await.unwrap();
        let operation = record_b
            .pending
            .expect("B's in-flight adoption")
            .operation_id;

        // A's old settled staging never re-emits its old object under B's
        // newer transition.
        let overlay_a2 = collect_ordinary(&ctx_a, &committed_a).await.unwrap();
        assert!(
            overlay_a2.ops.is_empty(),
            "old local staging never replaces another device's newer adoption"
        );
        assert!(
            overlay_a2.versions.is_empty(),
            "the old staged object is never re-emitted"
        );
        assert!(overlay_a2.drift >= 1);
        let record_a = agreement(&fixture_a, &path("a.txt")).await.unwrap();
        let pending = record_a.pending.expect("B's transition is observed");
        assert_eq!(
            pending.operation_id, operation,
            "another device's transition is never taken over"
        );
        assert_eq!(
            pending.evidence.candidate.unwrap().sha256,
            Sha256Digest::of(b"YYYY")
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// When the Hub reaches the final bytes without a PUT, settlement uses the
    /// actual matched object's validator — never the dispatched guard (which
    /// may name a stale validator or an expected absence) — so the next
    /// collection never re-imports the settled bytes.
    #[tokio::test]
    async fn settlement_without_a_put_captures_the_matched_validator() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let old_etag = remote.bucket.etag("a.txt");

        // The Hub reaches both desired contents without any PUT from us:
        // a.txt was re-uploaded through the website under a fresh validator
        // and b.txt appeared at its expected-absent key with exactly our
        // bytes.
        remote.bucket.put("a.txt", b"new!");
        remote.bucket.put("b.txt", b"made");
        let a_etag = remote.bucket.etag("a.txt");
        let b_etag = remote.bucket.etag("b.txt");

        let a_object = seed_payload(&remote.bucket, b"new!");
        let a_version = VersionId::new();
        let a_op = OperationId::new();
        let b_object = seed_payload(&remote.bucket, b"made");
        let b_version = VersionId::new();
        let b_op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(item.item_id, fixture.root_item, "a.txt", a_version, a_op),
                    change: ChangeKind::Content,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(ItemId::new(), fixture.root_item, "b.txt", b_version, b_op),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(a_version, a_object, "a.txt"),
                planned_version(b_version, b_object, "b.txt"),
            ],
        );
        // a.txt's planning capture is the stale pre-upload guard; b.txt's is
        // the expected absence the planning pass observed.
        let mut overlay = frozen_overlay(&path("a.txt"), 4, Sha256Digest::of(b"old!"), old_etag);
        overlay.guards.insert(path("b.txt"), None);
        let writes_before = remote.bucket.writes().len();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.unchanged, 2,
            "the Hub already holds the final bytes: no PUT"
        );
        assert_eq!(publication.written, 0);
        assert!(
            !remote.bucket.writes()[writes_before..]
                .iter()
                .any(|line| line.starts_with("ordinary ")),
            "no PUT is dispatched, only agreement bookkeeping"
        );

        // Settlement names the actual matched objects' validators.
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        match agreement(&fixture, &path("a.txt")).await.unwrap().agreed {
            AgreedState::Present(content) => assert_eq!(content.validator, a_etag),
            other => panic!("expected agreed present, got {other:?}"),
        }
        match agreement(&fixture, &path("b.txt")).await.unwrap().agreed {
            AgreedState::Present(content) => assert_eq!(content.validator, b_etag),
            other => panic!("expected agreed present, got {other:?}"),
        }

        // And no duplicate adoption on the next collection.
        let payloads = remote.bucket.payloads.lock().unwrap().len();
        let next = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            next.ops.is_empty(),
            "the settled bytes are never re-imported"
        );
        assert_eq!(remote.bucket.payloads.lock().unwrap().len(), payloads);
        fixture.state.close().await.unwrap();
    }

    /// The validator recorded in every matched/cleanup branch comes from the
    /// GET that proved the digest, never from an earlier HEAD — a same-size
    /// Hub re-upload between the HEAD and the GET never leaks its stale
    /// validator into the evidence.
    #[tokio::test]
    async fn matched_validators_come_from_the_get_that_proved_the_digest() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );

        // Phase A: a same-size Hub re-upload lands between the old name's
        // HEAD and the GET that proves its digest.
        remote.bucket.reupload_on_next_open("docs/old.txt", b"old!");
        let head_etag = remote.bucket.etag("docs/old.txt");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);
        let proved_etag = remote.bucket.etag("docs/old.txt");
        assert_ne!(
            proved_etag, head_etag,
            "the interleaved re-upload minted a fresh validator"
        );
        let record = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        let guard = record
            .pending
            .expect("a recorded cleanup transition")
            .evidence
            .destination
            .expect("guard evidence")
            .validator;
        assert_eq!(
            guard, proved_etag,
            "the cleanup evidence is the GET's validator, not the HEAD's"
        );
        assert_ne!(guard, head_etag);

        // Phase B: the cleanup target's unchanged check re-proves under
        // another same-size HEAD -> GET interleaving.
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        remote.bucket.put("docs/old.txt", b"old!");
        remote.bucket.reupload_on_next_open("docs/old.txt", b"old!");
        let head2_etag = remote.bucket.etag("docs/old.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            overlay.ops.is_empty(),
            "the unchanged old name stays suppressed"
        );
        let final_etag = remote.bucket.etag("docs/old.txt");
        assert_ne!(final_etag, head2_etag);
        let guard = overlay
            .guards
            .get(&path("docs/old.txt"))
            .cloned()
            .flatten()
            .expect("a cleanup guard capture");
        assert_eq!(
            guard.validator, final_etag,
            "the cleanup guard is the GET's validator, not the HEAD's"
        );
        assert_eq!(guard.sha256, Sha256Digest::of(b"old!"));
        fixture.state.close().await.unwrap();
    }

    /// Batch cleanup covers exactly the paths live before the batch and
    /// removed by it: an already-deleted file whose same bytes were recreated
    /// across the batch split is never a cleanup target of a later batch.
    #[tokio::test]
    async fn already_deleted_items_are_never_batch_cleanup_targets() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"data").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // Batch 1 deletes the file: exactly one manual action.
        let op = OperationId::new();
        let tombstone = ItemRecord {
            deleted: true,
            deletion_operation: Some(op),
            item_revision: op,
            ..item.to_record()
        };
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: tombstone,
                change: ChangeKind::Deletion,
                old_revision: None,
            }],
            vec![],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);
        let after_delete = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let first = agreement(&fixture, &path("a.txt")).await.unwrap();
        let first_revision = first.revision;

        // Across the batch split the same bytes are recreated at the same
        // ordinary name (through the Hub) before the manual removal happens.
        remote.bucket.put("a.txt", b"data");

        // Batch 2 is an unrelated create: the already-deleted file is never a
        // cleanup target of it.
        let c_object = seed_payload(&remote.bucket, b"ccc!");
        let c_version = VersionId::new();
        let c_op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), fixture.root_item, "c.txt", c_version, c_op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(c_version, c_object, "c.txt")],
        );
        let publication = publish_ordinary(
            &ctx,
            &after_delete,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.manual, 0,
            "an already-deleted file is never a batch cleanup target"
        );
        assert_eq!(publication.written, 1);
        assert_eq!(
            remote.bucket.bytes_of("a.txt").unwrap(),
            b"data",
            "the recreated bytes are untouched"
        );
        let second = agreement(&fixture, &path("a.txt")).await.unwrap();
        assert_eq!(
            second.revision, first_revision,
            "a later batch never rewrites the deleted file's record"
        );
        fixture.state.close().await.unwrap();
    }

    /// A moved file's new name is proven to hold the item's exact bytes
    /// before its old-name removal is ever requested — including a populated
    /// directory-only rename (whose moved files derive from the live
    /// before/after paths) and a blocked destination (which never reaches the
    /// request).
    #[tokio::test]
    async fn moved_files_publish_new_names_before_old_name_removal_is_requested() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_state = state_at(&committed, fixture.root_item, "docs");
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let version = item.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"old!");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            version,
            &object,
            "old.txt",
        );

        // A populated directory rename whose batch carries only the
        // directory's own location operation.
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "docs2".to_owned(),
                    item_revision: op,
                    location_operation: op,
                    ..docs_state.to_record()
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        // The moved file's bytes land at its new key first...
        assert_eq!(
            publication.written, 1,
            "the moved file publishes at its new name"
        );
        assert_eq!(remote.bucket.bytes_of("docs2/old.txt").unwrap(), b"old!");
        // ...and only then is the old name's removal requested.
        assert_eq!(publication.manual, 1);
        let record = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        let pending = record.pending.expect("a recorded cleanup transition");
        assert_eq!(pending.kind, TransitionKind::RenameCleanup);
        assert_eq!(
            pending.desired,
            DesiredState::RenameCleanup {
                destination: path("docs2/old.txt")
            }
        );
        assert!(
            remote.bucket.bytes_of("docs/old.txt").is_some(),
            "the old bytes stay untouched"
        );

        // A blocked destination never reaches the removal request: the new
        // name does not hold the bytes, so the old name keeps them.
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let committed = adopt(
            &fixture,
            &ctx,
            &remote,
            &committed,
            "keep/hold.txt",
            b"hold",
        )
        .await;
        let keep_state = state_at(&committed, fixture.root_item, "keep");
        let hold = state_at(&committed, fixture.root_item, "keep/hold.txt");
        let hold_version = hold.content_version_id.unwrap();
        let hold_object = seed_payload(&remote.bucket, b"hold");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            hold_version,
            &hold_object,
            "hold.txt",
        );
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "keep2".to_owned(),
                    item_revision: op,
                    location_operation: op,
                    ..keep_state.to_record()
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![],
        );
        remote.bucket.race_next();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.unlanded, 1,
            "the blocked destination blocks the commit"
        );
        assert_eq!(
            publication.manual, 0,
            "no removal is requested without proven new-path bytes"
        );
        let record = agreement(&fixture, &path("keep/hold.txt")).await.unwrap();
        assert!(record.pending.is_none(), "the old name keeps its bytes");
        assert!(remote.bucket.bytes_of("keep/hold.txt").is_some());
        fixture.state.close().await.unwrap();
    }

    /// A later import's retain failure (an actual retained-source failure at
    /// the ingest boundary) never blocks the ready work: the failed path
    /// stays pending and the ready subset commits.
    #[tokio::test]
    async fn a_later_imports_retain_failure_never_blocks_ready_work() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"aaaa");
        remote.bucket.put("b.txt", b"bbbb");
        // The second import's retained source changes underneath the ingest
        // boundary: its real verification fails.
        remote.bucket.poison_source_of(Sha256Digest::of(b"bbbb"));

        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")).unwrap(),
            &(4, Sha256Digest::of(b"aaaa"))
        );
        assert!(
            !overlay.adopted.contains_key(&path("b.txt")),
            "the failed import stays pending"
        );
        assert!(overlay.drift >= 1);

        // The ready subset commits; the failed path is not claimed.
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        let a_state = state_at(&committed, fixture.root_item, "a.txt");
        assert_eq!(a_state.content_sha256, Some(Sha256Digest::of(b"aaaa")));
        assert!(
            !crate::sync::ordinary::catalog_paths(&committed, fixture.root_item)
                .unwrap()
                .contains_key(&path("b.txt")),
            "the failed path is never claimed"
        );

        // Retried once its source recovers: the same path imports intact.
        let retry = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            retry.adopted.get(&path("b.txt")).unwrap(),
            &(4, Sha256Digest::of(b"bbbb"))
        );
        fixture.state.close().await.unwrap();
    }

    /// A listed directory entry never joins file guard collection and is
    /// never imported as a zero-byte file — even when the catalog carries the
    /// directory path (`photos` plus `photos/cat.jpg` on later writable
    /// rounds).
    #[tokio::test]
    async fn directory_listing_entries_never_join_file_guard_collection() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        remote.bucket.put("photos/cat.jpg", b"meow");
        remote.bucket.seed_directory("photos");
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(overlay.versions.len(), 1);
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();

        // A second writable round: the listed directory entry is structure.
        let second = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            second.ops.is_empty(),
            "a directory entry is never imported as a file"
        );
        assert!(second.versions.is_empty());
        assert!(
            !second.guards.contains_key(&path("photos")),
            "a directory entry never joins file guard collection"
        );
        assert_eq!(
            remote.bucket.payloads.lock().unwrap().len(),
            1,
            "nothing is re-imported"
        );

        let third = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(third.ops.is_empty());
        assert_eq!(third.drift, 0);
        assert!(
            third.guards.contains_key(&path("photos/cat.jpg")),
            "the file's guard is collected"
        );
        fixture.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Review regressions: proven result validators, own-guard resume, peer
    // CAS races, conflict-copy ordering, post-HEAD Hub changes, recreated old
    // names, revived parents, quarantined collisions, GET 404 isolation,
    // read-only content evidence and staging occupancy
    // -----------------------------------------------------------------------

    fn directory_record(
        item_id: ItemId,
        parent: ItemId,
        name: &str,
        revision: OperationId,
    ) -> ItemRecord {
        ItemRecord {
            item_id,
            parent_id: Some(parent),
            name: name.to_owned(),
            kind: ItemKind::Directory,
            item_revision: revision,
            content_version_id: None,
            deleted: false,
            content_operation: revision,
            location_operation: revision,
            deletion_operation: None,
        }
    }

    /// A dispatched guard never proves the desired digest: after an unlanded
    /// same-size replacement the next collection must treat the destination as
    /// the old bytes (its own identity), never as the transition's content.
    #[tokio::test]
    async fn unlanded_same_size_replacement_never_proves_the_desired_digest() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // A same-size local replacement whose guarded write loses its race.
        let object = seed_payload(&remote.bucket, b"new!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, fixture.root_item, "a.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "a.txt")],
        );
        let guard_overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"old!"),
            remote.bucket.etag("a.txt"),
        );
        remote.bucket.drop_next();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);

        // The staged result validator never came from the dispatched guard:
        // the next collection sees the destination for exactly what it holds.
        let second = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            !second.adopted.contains_key(&path("a.txt")),
            "the unlanded desired bytes are never claimed at the key"
        );
        let guard = second
            .guards
            .get(&path("a.txt"))
            .cloned()
            .flatten()
            .expect("a destination guard is captured");
        assert_eq!(guard.sha256, Sha256Digest::of(b"old!"));
        assert_ne!(
            guard.sha256,
            Sha256Digest::of(b"new!"),
            "a dispatched guard proves the destination's identity, never the desired digest"
        );
        // The interrupted publication stays pending for re-drive; it is never
        // settled against the wrong bytes.
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        assert!(
            record.pending.is_some(),
            "the interrupted publication is re-driven"
        );
        assert!(
            matches!(&record.agreed, AgreedState::Present(content) if content.sha256 == Sha256Digest::of(b"old!")),
            "an unlanded same-size replacement never settles the desired digest"
        );
        fixture.state.close().await.unwrap();
    }

    /// A write resumes only the guard **its own operation** dispatched: a
    /// peer's transition is never inherited by kind and bytes alone.
    #[tokio::test]
    async fn a_write_resumes_only_the_guard_its_own_operation_dispatched() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);
        remote.bucket.put("docs/report.txt", b"old!");

        // Both devices settle the file.
        let overlay_a = collect_ordinary(&ctx_a, &root_a).await.unwrap();
        let committed_a = apply_ops(&root_a, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_a, &committed_a)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let committed_b = apply_ops(&root_b, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b)
                .await
                .unwrap()
                .ops
                .is_empty()
        );

        // Device A dispatches its guarded replacement under its planning
        // capture and loses the race: the shared record carries A's pending
        // transition with exactly that guard.
        let item = state_at(&committed_a, root_item, "docs/report.txt");
        let docs_id = state_at(&committed_a, root_item, "docs").item_id;
        let old_etag = remote.bucket.etag("docs/report.txt");
        let object = seed_payload(&remote.bucket, b"ours!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "report.txt")],
        );
        remote.bucket.race_next();
        let publication = publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &frozen_overlay(
                &path("docs/report.txt"),
                4,
                Sha256Digest::of(b"old!"),
                old_etag.clone(),
            ),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);

        // Device B plans the same content with no capture of its own. It must
        // dispatch create-only: A's dispatched guard belongs to A's operation.
        let writes_before_b = remote.bucket.writes().len();
        let publication = publish_ordinary(
            &ctx_b,
            &committed_b,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert!(publication.unlanded >= 1);
        let writes = remote.bucket.writes();
        let by_b = &writes[writes_before_b..];
        assert!(
            by_b.iter()
                .any(|line| line == "ordinary docs/report.txt create"),
            "a peer without frozen authority may only create, got {by_b:?}"
        );
        assert!(
            !by_b
                .iter()
                .any(|line| line.starts_with("ordinary docs/report.txt replace:")),
            "another device's dispatched guard is never inherited by kind and bytes, got {by_b:?}"
        );
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"old!",
            "both devices' versions survive"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// The recorded guard is exactly the guard the write dispatched — never
    /// an older one — and the resume re-dispatches that same guard.
    #[tokio::test]
    async fn the_recorded_guard_is_never_older_than_the_dispatched_one() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let object = seed_payload(&remote.bucket, b"new!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, fixture.root_item, "a.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "a.txt")],
        );
        let first_guard = remote.bucket.etag("a.txt");
        remote.bucket.race_next();
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &frozen_overlay(
                &path("a.txt"),
                4,
                Sha256Digest::of(b"old!"),
                first_guard.clone(),
            ),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();

        // A same-bytes Hub re-upload mints the validator the next planning
        // pass captures; the resumed write dispatches exactly that guard and
        // records exactly that guard.
        remote.bucket.put("a.txt", b"old!");
        let second_guard = remote.bucket.etag("a.txt");
        assert_ne!(second_guard, first_guard);
        remote.bucket.race_next();
        let before = remote.bucket.writes().len();
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &frozen_overlay(
                &path("a.txt"),
                4,
                Sha256Digest::of(b"old!"),
                second_guard.clone(),
            ),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        let pending = record.pending.expect("the publication stays pending");
        assert_eq!(
            pending
                .evidence
                .destination
                .expect("the dispatched guard is recorded")
                .validator,
            second_guard,
            "the recorded guard is the dispatched one, never an older one"
        );
        let writes = remote.bucket.writes();
        assert!(
            writes[before..].contains(&format!("ordinary a.txt replace:{second_guard}")),
            "{writes:?}"
        );
        // The resume re-dispatches exactly the guard its operation dispatched.
        let before = writes.len();
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let writes = remote.bucket.writes();
        assert!(
            writes[before..].contains(&format!("ordinary a.txt replace:{second_guard}")),
            "the resume dispatches its own operation's guard, got {writes:?}"
        );
        assert!(
            !writes[before..]
                .iter()
                .any(|line| line == &format!("ordinary a.txt replace:{first_guard}")),
            "the resume never falls back to an older guard, got {writes:?}"
        );
        fixture.state.close().await.unwrap();
    }

    /// A peer installing a transition between the proving GET and the settle
    /// CAS causes replanning — its recovery evidence is never erased by a
    /// blind settle retry.
    #[tokio::test]
    async fn a_peer_transition_between_get_and_cas_is_never_erased() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let cancel = CancellationToken::new();
        let path = path("a.txt");
        let binding_a = binding(&fixture_a);
        let binding_b = binding(&fixture_b);

        // A records its pending transition and proves the destination state
        // it will settle against.
        let item_a = ItemId::new();
        ordinary_agreement::record_pending(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding_a,
            &path,
            None,
            item_a,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"ours"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let proved = ordinary_agreement::load(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding_a,
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();

        // A peer decides against the record as it reads it and installs its
        // own transition between A's GET and A's CAS — bound to that exact
        // revision.
        let item_b = ItemId::new();
        let decided_b = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            &cancel,
        )
        .await
        .unwrap();
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            decided_b.as_ref(),
            item_b,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"theirs"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_operation = work_b.record.pending.as_ref().unwrap().operation_id;

        // A settles only the agreement revision its verification proved: the
        // race is a stale CAS, never an overwrite.
        let content = AgreedContent {
            size: 4,
            sha256: Sha256Digest::of(b"ours"),
            validator: "\"settled\"".to_owned(),
            item_id: item_a,
            version_id: VersionId::new(),
            revision: OperationId::new(),
        };
        let result = ordinary_agreement::settle_present(
            &ordinary_agreement::AgreementContext::new(
                &fixture_a.account,
                &remote,
                fixture_a.connection,
                &cancel,
            ),
            &binding_a,
            &path,
            &proved,
            &content,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(OrdinaryError::Stale)),
            "a peer's transition between GET and CAS forces replanning"
        );

        // The peer's transition — its durable recovery evidence — survives.
        let shared = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = shared
            .record
            .pending
            .expect("the peer's transition survives");
        assert_eq!(pending.operation_id, peer_operation);
        assert_eq!(
            pending.desired,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"theirs")
            }
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// The conflict copy is proven at its key before its source is replaced;
    /// when the copy's PUT fails nothing is replaced, so both versions survive
    /// into the next round.
    #[tokio::test]
    async fn conflict_copy_lands_and_proves_before_its_source_is_replaced() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"lose").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // The preserved conflict copy of the losing claim plus the winning
        // replacement of its source — the source's op listed first, so only
        // the dependency can order them.
        let copy_version = VersionId::new();
        let copy_op = OperationId::new();
        let win_version = VersionId::new();
        let win_op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(
                        item.item_id,
                        fixture.root_item,
                        "a.txt",
                        win_version,
                        win_op,
                    ),
                    change: ChangeKind::Content,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        fixture.root_item,
                        "a (conflict 1234567890ab).txt",
                        copy_version,
                        copy_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(win_version, seed_payload(&remote.bucket, b"win!"), "a.txt"),
                planned_version(
                    copy_version,
                    seed_payload(&remote.bucket, b"lose"),
                    "a (conflict 1234567890ab).txt",
                ),
            ],
        );
        let guard_overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"lose"),
            remote.bucket.etag("a.txt"),
        );

        // The copy's PUT loses its race: the source is never replaced and
        // both versions survive untouched.
        remote.bucket.race_next();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert!(publication.unlanded >= 1);
        let writes = remote.bucket.writes();
        assert!(
            !writes
                .iter()
                .any(|line| line.starts_with("ordinary a.txt ")),
            "a source is never replaced before its preserved copy is proven, got {writes:?}"
        );
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"lose");
        assert!(
            remote
                .bucket
                .bytes_of("a (conflict 1234567890ab).txt")
                .is_none()
        );

        // The next round lands the copy first and proves it before replacing
        // the source: both versions survive at their own keys.
        let before = writes.len();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 2);
        assert_eq!(publication.unlanded, 0);
        let writes = remote.bucket.writes();
        let copy_index = writes[before..]
            .iter()
            .position(|line| line.starts_with("ordinary a (conflict 1234567890ab).txt "))
            .unwrap();
        let source_index = writes[before..]
            .iter()
            .position(|line| line.starts_with("ordinary a.txt "))
            .unwrap();
        assert!(
            copy_index < source_index,
            "the conflict copy lands and proves before its source is replaced, got {writes:?}"
        );
        assert_eq!(
            remote
                .bucket
                .bytes_of("a (conflict 1234567890ab).txt")
                .unwrap(),
            b"lose"
        );
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"win!");
        fixture.state.close().await.unwrap();
    }

    /// Hub edits and removals arriving after a `HEAD` commit carried the
    /// transition's bytes are reconciled as ordinary truth — never drifted
    /// past forever.
    #[tokio::test]
    async fn hub_changes_after_head_commits_are_reconciled_not_drifted() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("edit.txt", b"old!");
        remote.bucket.put("gone.txt", b"bye!");

        // The adoptions commit through the `HEAD` write.
        let first = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(first.adopted.len(), 2);
        let committed = apply_ops(&root, &first.ops, &first.versions).unwrap();

        // A Hub edit and a Hub removal arrive after that commit.
        remote.bucket.put("edit.txt", b"hub!");
        remote.bucket.direct_delete("gone.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("edit.txt")).unwrap(),
            &(4, Sha256Digest::of(b"hub!")),
            "the post-commit Hub edit is adopted as fresh content"
        );
        assert!(
            overlay
                .ops
                .iter()
                .any(|op| op.record.deleted && op.record.name == "gone.txt"),
            "the post-commit Hub removal is reconciled as a removal, got {:?}",
            overlay.ops
        );
        fixture.state.close().await.unwrap();
    }

    /// A recreated old name gets a fresh catalog identity when its derived
    /// identity is live at another path: both paths, both identities and both
    /// digests survive.
    #[tokio::test]
    async fn recreated_old_names_get_fresh_identities_and_preserve_both_paths() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_state = state_at(&committed, fixture.root_item, "docs");
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let derived_id = item.item_id;

        // The file moves to a new name: its identity travels with it.
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_state.item_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();

        // The user recreates the old name through the Hub with new content.
        remote.bucket.put("docs/old.txt", b"new!");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let recreated = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "old.txt")
            .expect("the recreated old name joins the catalog");
        assert_ne!(
            recreated.record.item_id, derived_id,
            "a recreated old name never claims the identity now live at another path"
        );
        assert_eq!(
            overlay.adopted.get(&path("docs/old.txt")).unwrap(),
            &(4, Sha256Digest::of(b"new!"))
        );
        let merged = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let merged_paths =
            crate::sync::ordinary::catalog_paths(&merged, fixture.root_item).unwrap();
        let new_state = merged_paths
            .get(&path("docs/new.txt"))
            .expect("the renamed path survives");
        let old_state = merged_paths
            .get(&path("docs/old.txt"))
            .expect("the recreated path survives");
        assert_eq!(new_state.item_id, derived_id);
        assert_eq!(new_state.content_sha256, Some(Sha256Digest::of(b"old!")));
        assert_ne!(old_state.item_id, new_state.item_id);
        assert_eq!(old_state.content_sha256, Some(Sha256Digest::of(b"new!")));
        fixture.state.close().await.unwrap();
    }

    /// Revived parent directories are emitted before their children, each at
    /// its actual path — never zipped onto the wrong prefix.
    #[tokio::test]
    async fn revived_parent_directories_emit_before_children_at_their_actual_paths() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let a_id = ItemId::new();
        let b_id = ItemId::new();
        let b_op = OperationId::new();
        let b_tombstone = ItemRecord {
            deleted: true,
            deletion_operation: Some(b_op),
            item_revision: b_op,
            content_operation: b_op,
            location_operation: b_op,
            ..directory_record(b_id, a_id, "b", b_op)
        };
        let committed = view(vec![
            root_state(fixture.root_item),
            ItemState::from_record(
                &directory_record(a_id, fixture.root_item, "a", OperationId::new()),
                None,
                None,
            )
            .unwrap(),
            ItemState::from_record(&b_tombstone, None, None).unwrap(),
        ]);

        remote.bucket.put("a/b/c/d.txt", b"deep");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let names: Vec<&str> = overlay
            .ops
            .iter()
            .map(|op| op.record.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["b", "c", "d.txt"],
            "parents come before their child at their actual paths"
        );
        assert!(
            !overlay.ops[0].record.deleted,
            "the tombstoned parent is revived"
        );
        assert_eq!(overlay.ops[0].record.item_id, b_id);
        let merged = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let merged_paths =
            crate::sync::ordinary::catalog_paths(&merged, fixture.root_item).unwrap();
        assert!(
            merged_paths.contains_key(&path("a/b")),
            "the revived parent keeps its actual path"
        );
        assert!(merged_paths.contains_key(&path("a/b/c")));
        assert!(merged_paths.contains_key(&path("a/b/c/d.txt")));
        assert_eq!(merged_paths.get(&path("a/b")).unwrap().item_id, b_id);
        fixture.state.close().await.unwrap();
    }

    /// Colliding inventory entries are quarantined from the mutation plan —
    /// surfaced by exact path — while unrelated ready work proceeds.
    #[tokio::test]
    async fn colliding_inventory_entries_quarantine_while_ready_work_proceeds() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        // One parent, two names Windows folds together, plus unrelated work.
        remote.bucket.put("Docs/x.txt", b"one");
        remote.bucket.put("docs/x.txt", b"two");
        remote.bucket.put("z.txt", b"zzz");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(
            overlay.adopted.contains_key(&path("z.txt")),
            "unrelated ready work proceeds"
        );
        assert!(
            !overlay.adopted.contains_key(&path("Docs/x.txt"))
                && !overlay.adopted.contains_key(&path("docs/x.txt")),
            "both case-equivalent directory components stay out of the mutation plan"
        );
        assert!(
            overlay
                .conflicts
                .iter()
                .any(|conflict| conflict.key == "docs"),
            "the collision is surfaced at its exact directory component, got {:?}",
            overlay.conflicts
        );
        assert!(overlay.drift >= 1);

        // A file/directory collision against the managed namespace quarantines
        // the colliding cluster and leaves unrelated work ready.
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        remote.bucket.put("a", b"file");
        remote.bucket.put("a/b.txt", b"child");
        remote.bucket.put("w.txt", b"www");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            overlay.adopted.contains_key(&path("w.txt")),
            "unrelated ready work proceeds"
        );
        assert!(
            !overlay.adopted.contains_key(&path("a")),
            "the colliding file never joins"
        );
        assert!(
            !overlay.adopted.contains_key(&path("a/b.txt")),
            "its child never joins either"
        );
        assert!(
            overlay
                .conflicts
                .iter()
                .any(|conflict| conflict.key.starts_with('a')),
            "the collision is surfaced at its exact path, got {:?}",
            overlay.conflicts
        );
        assert_eq!(
            remote.bucket.bytes_of("a").unwrap(),
            b"file",
            "nothing is rewritten"
        );
        fixture.state.close().await.unwrap();
    }

    /// Different leaf names do not hide a case collision between their
    /// directory components. Both subtrees are quarantined before any import
    /// staging, while an unrelated object is adopted and the overlay remains
    /// constructible instead of rejecting the whole round.
    #[tokio::test]
    async fn directory_case_collision_quarantines_before_staging_and_allows_unrelated_import() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("Photos/a.jpg", b"upper parent");
        remote.bucket.put("photos/b.jpg", b"lower parent");
        remote.bucket.put("unrelated.txt", b"ready");

        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("unrelated.txt")),
            Some(&(5, Sha256Digest::of(b"ready")))
        );
        assert!(!overlay.adopted.contains_key(&path("Photos/a.jpg")));
        assert!(!overlay.adopted.contains_key(&path("photos/b.jpg")));
        assert!(overlay.quarantined.contains(&path("Photos")));
        assert!(overlay.quarantined.contains(&path("photos")));
        assert!(overlay.quarantined.contains(&path("Photos/a.jpg")));
        assert!(overlay.quarantined.contains(&path("photos/b.jpg")));
        assert!(
            overlay
                .conflicts
                .iter()
                .any(|conflict| conflict.key == "photos"
                    && matches!(&conflict.kind, OrdinaryConflictKind::CaseCollision { with } if with == "Photos"))
        );
        assert_eq!(overlay.ops.len(), 1, "only the unrelated import joins");
        overlay_view(&root, &overlay).unwrap();
        assert_eq!(
            remote.bucket.payloads.lock().unwrap().len(),
            1,
            "neither colliding object was staged and retained"
        );
        fixture.state.close().await.unwrap();
    }

    /// A `GET` 404 is the path-scoped disappearance of that exact key — the
    /// listed-object race is isolated to its own path — while an invalid
    /// response stays hard damage.
    #[tokio::test]
    async fn get_404_is_a_path_scoped_disappearance_isolated_per_key() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"aaaa");
        remote.bucket.put("z.txt", b"zzzz");
        remote.bucket.delete_on_next_open("a.txt");

        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(
            overlay.adopted.contains_key(&path("z.txt")),
            "the listed-object race is isolated to its own path"
        );
        assert!(!overlay.adopted.contains_key(&path("a.txt")));
        assert!(overlay.drift >= 1, "the raced path stays pending");

        // The disappearance verdict is one direct absence of the exact key.
        remote.bucket.put("a.txt", b"aaaa");
        remote.bucket.delete_on_next_open("a.txt");
        let check = verify_destination(&ctx, &path("a.txt"), 4, &Sha256Digest::of(b"aaaa"))
            .await
            .unwrap();
        assert_eq!(check, DestinationCheck::Absent);

        // An invalid response is never weakened into an absence.
        remote.bucket.poison_open_of("a.txt");
        assert!(
            verify_destination(&ctx, &path("a.txt"), 4, &Sha256Digest::of(b"aaaa"))
                .await
                .is_err(),
            "an invalid response stays hard damage"
        );
        fixture.state.close().await.unwrap();
    }

    /// Read-only drift rests on content evidence: a same-size Hub edit is
    /// drift, a same-bytes re-upload stays settled.
    #[tokio::test]
    async fn read_only_drift_uses_content_evidence_not_size() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let read_only = context(&fixture, &remote, &scheduler, &cancel, false);

        // Same size, different bytes: drift on content evidence.
        remote.bucket.put("a.txt", b"new!");
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(
            overlay.drift >= 1,
            "a same-size content change is never settled on size alone"
        );
        assert!(
            overlay.ops.is_empty(),
            "read-only rounds never plan remote mutations"
        );

        // Same bytes under a fresh validator: still settled content.
        remote.bucket.put("a.txt", b"old!");
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(
            overlay.drift, 0,
            "the same bytes are settled content evidence"
        );
        assert!(
            remote.bucket.writes().is_empty(),
            "zero mutations on read-only connections"
        );
        fixture.state.close().await.unwrap();
    }

    /// A settled tombstone never drifts — settled means settled, on every
    /// later round.
    #[tokio::test]
    async fn settled_tombstones_never_drift_on_read_only_connections() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "gone.txt", b"bye!").await;

        // The Hub-side deletion commits its tombstone and settles.
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(tomb.ops.iter().any(|op| op.record.deleted));
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        assert!(matches!(
            agreement(&fixture, &path("gone.txt")).await.unwrap().agreed,
            AgreedState::Deleted(_)
        ));

        // Read-only rounds stay silent on the settled tombstone, forever.
        let read_only = context(&fixture, &remote, &scheduler, &cancel, false);
        for _ in 0..2 {
            let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
            assert_eq!(overlay.drift, 0, "a settled tombstone never drifts");
        }
        fixture.state.close().await.unwrap();
    }

    /// Reusable staged work persists while the transition is pending and its
    /// snapshot retires at settlement, so staging occupancy returns to
    /// baseline.
    #[tokio::test]
    async fn reusable_staging_persists_while_pending_and_retires_at_settlement() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        let object = seed_payload(&remote.bucket, b"hello");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), fixture.root_item, "x.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "x.txt")],
        );
        let overlay = OrdinaryOverlay::default();

        // The write source is staged once for the dispatched write.
        remote.bucket.drop_next();
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(
            snapshots.len(),
            1,
            "the write source is staged exactly once"
        );
        let staged_file = snapshots[0].path.clone();
        assert!(staged_file.exists());

        // While the transition stays pending the staged work is reused, never
        // re-staged.
        for _ in 0..2 {
            remote.bucket.drop_next();
            let publication = publish_ordinary(
                &ctx,
                &root,
                &plan.remote_ops,
                &plan.versions,
                &overlay,
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
            assert!(publication.unlanded >= 1);
            let snapshots = fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap();
            assert_eq!(
                snapshots.len(),
                1,
                "reusable staging persists while pending"
            );
        }

        // The write lands and its proven staged source retires immediately;
        // the later commit settles the transition with occupancy at baseline.
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        let committed = apply_ops(&root, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        assert!(
            agreement(&fixture, &path("x.txt"))
                .await
                .unwrap()
                .pending
                .is_none()
        );
        assert!(
            !staged_file.exists(),
            "the staged bytes are physically released"
        );
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(snapshots.len(), 1);
        assert!(
            snapshots
                .iter()
                .all(|snapshot| matches!(snapshot.status, hfdrive_state::SnapshotStatus::Released)),
            "settled staging is retired, got {:?}",
            snapshots
                .iter()
                .map(|snapshot| snapshot.status)
                .collect::<Vec<_>>()
        );
        fixture.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Ordinary-tree review regressions: guard/catalog binding, landed-publish
    // recovery, revision-bound pending installs, live-over-tombstone indexing,
    // offline recovery, exact replay identities, staging bootstrap, component
    // quarantine, native content identity, instruction withdrawal, snapshot
    // retirement, dead staging retirement and freed directory names
    // -----------------------------------------------------------------------

    /// Replacement guards are bound to the catalog the round planned against:
    /// two devices where B commits and settles before A collects never let A's
    /// stale round replace B's settled bytes — the round refreshes and replans
    /// instead of acting on stale authority.
    #[tokio::test]
    async fn replacement_guards_are_bound_to_the_rounds_catalog() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);
        remote.bucket.put("docs/report.txt", b"old!");

        // Both devices converge on the settled file.
        let overlay_a = collect_ordinary(&ctx_a, &root_a).await.unwrap();
        let committed_a = apply_ops(&root_a, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_a, &committed_a)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let committed_b = apply_ops(&root_b, &overlay_a.ops, &overlay_a.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b)
                .await
                .unwrap()
                .ops
                .is_empty()
        );

        // Device A plans a local edit against its committed view.
        let item = state_at(&committed_a, root_item, "docs/report.txt");
        let docs_id = state_at(&committed_a, root_item, "docs").item_id;
        let object = seed_payload(&remote.bucket, b"ours!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, docs_id, "report.txt", version, op),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version, object, "report.txt")],
        );

        // B commits and settles its own edit before A collects.
        remote.bucket.put("docs/report.txt", b"theirs");
        let overlay_b = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        let committed_b2 = apply_ops(&committed_b, &overlay_b.ops, &overlay_b.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_b2)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        let theirs_etag = remote.bucket.etag("docs/report.txt");

        // A collects against its stale committed view: the latest agreement
        // item/version is not the round's catalog — refresh and replan, never
        // a guard captured against stale evidence.
        let overlay = collect_ordinary(&ctx_a, &committed_a).await.unwrap();
        assert!(
            overlay.replan.contains(&path("docs/report.txt")),
            "an agreement that disagrees with the round's catalog forces a replan"
        );
        assert!(
            !overlay.guards.contains_key(&path("docs/report.txt")),
            "no replacement guard is captured from an unbound agreement"
        );
        assert!(overlay.drift >= 1);

        // A's publication of that round dispatches nothing at the key.
        let writes_before = remote.bucket.writes().len();
        let publication = publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 0);
        assert_eq!(
            publication.unlanded, 1,
            "the batch never claims bytes it did not publish"
        );
        assert_eq!(
            remote.bucket.bytes_of("docs/report.txt").unwrap(),
            b"theirs",
            "B's settled bytes survive A's stale round"
        );
        assert!(
            !remote.bucket.writes()[writes_before..]
                .iter()
                .any(|line| line.starts_with("ordinary ")),
            "no write is dispatched against stale authority"
        );

        // The refreshed round binds to B's settled state and captures exactly
        // its validator as the replacement guard.
        let refreshed = collect_ordinary(&ctx_a, &committed_b2).await.unwrap();
        assert!(refreshed.replan.is_empty(), "the refreshed round is bound");
        let guard = refreshed
            .guards
            .get(&path("docs/report.txt"))
            .and_then(|guard| guard.clone())
            .expect("the refreshed round captures the bound guard");
        assert_eq!(guard.validator, theirs_etag);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// A verified Publish whose `HEAD` race was lost recovers its exact
    /// catalog mutation from the transition's durable evidence — the same
    /// catalog identity, immutable version and display — instead of drifting.
    #[tokio::test]
    async fn a_landed_publish_recovers_its_exact_mutation_when_head_loses_the_race() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // A local new file publishes to its ordinary key (a conflict copy's
        // exact shape); the batch's `HEAD` write then loses its race and the
        // catalog never carries the mutation.
        let object = seed_payload(&remote.bucket, b"hello");
        let version = VersionId::new();
        let op = OperationId::new();
        let item_id = ItemId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item_id, fixture.root_item, "report.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object.clone(), "report.txt")],
        );
        let capture = staged_source(&fixture, object.key.upload_id(), b"hello");
        let mut captured = BTreeMap::new();
        captured.insert(object.key.upload_id(), capture);
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert!(
            agreement(&fixture, &path("report.txt"))
                .await
                .unwrap()
                .pending
                .is_some(),
            "the landed publish stays pending until its commit"
        );

        // The `HEAD` race is lost: the next round plans against the old
        // catalog and must recover the exact mutation from durable evidence.
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(overlay.drift, 0, "a verified publish never drifts");
        let recovered = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "report.txt")
            .expect("the landed publish re-emits its exact mutation");
        assert_eq!(
            recovered.record.item_id, item_id,
            "the exact catalog identity is recovered, never re-minted"
        );
        assert_eq!(
            recovered.record.item_revision, op,
            "the exact catalog operation is recovered"
        );
        assert_eq!(recovered.record.content_version_id, Some(version));
        assert_eq!(overlay.versions.len(), 1);
        assert_eq!(overlay.versions[0].version_id, plan.versions[0].version_id);
        assert_eq!(overlay.versions[0].object, plan.versions[0].object);
        assert_eq!(
            overlay.versions[0].display.modified_at, plan.versions[0].display.modified_at,
            "the exact display timestamp is replayed"
        );
        fixture.state.close().await.unwrap();
    }

    /// A pending-record installation binds to the agreement revision its
    /// decision was made against: a peer installing its transition in the
    /// window is never overwritten with old evidence.
    #[tokio::test]
    async fn a_pending_install_binds_to_the_revision_its_decision_used() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let cancel = CancellationToken::new();
        let path = path("a.txt");
        let binding_a = binding(&fixture_a);
        let binding_b = binding(&fixture_b);

        // A decides against a proven-absent record.
        let decided = ordinary_agreement::load(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding_a,
            &path,
            &cancel,
        )
        .await
        .unwrap();
        assert!(decided.is_none());

        // A peer installs its own transition before A's install lands.
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            None,
            ItemId::new(),
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"theirs"),
            },
            TransitionEvidence {
                candidate: None,
                destination: Some(DestinationEvidence {
                    size: 4,
                    sha256: Sha256Digest::of(b"theirs"),
                    validator: "\"theirs\"".to_owned(),
                }),
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_operation = work_b.record.pending.as_ref().unwrap().operation_id;

        // A's install is bound to the revision its decision used: the record
        // moved, so it replans and the peer's evidence survives untouched.
        let result = ordinary_agreement::record_pending(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding_a,
            &path,
            decided.as_ref(),
            ItemId::new(),
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"ours"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await;
        assert!(
            matches!(result, Err(OrdinaryError::Stale)),
            "an installation never binds to a revision its decision never saw"
        );
        let shared = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = shared
            .record
            .pending
            .expect("the peer's transition survives");
        assert_eq!(pending.operation_id, peer_operation);
        assert_eq!(
            pending.evidence.destination.as_ref().unwrap().validator,
            "\"theirs\"",
            "the peer's old evidence is never overwritten"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// The working index prefers the live item when a tombstone shares its
    /// path — even when the catalog iterates the tombstone last.
    #[tokio::test]
    async fn a_rename_with_the_tombstone_visited_last_prefers_the_live_item() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        // The tombstone's identity sorts after the live item's, so the catalog
        // visits it last: the live occupant still wins the path.
        let (live_id, tombstone_id) = loop {
            let (a, b) = (ItemId::new(), ItemId::new());
            if a < b {
                break (a, b);
            }
        };
        let op = OperationId::new();
        let version = VersionId::new();
        let renamed = ItemRecord {
            item_id: live_id,
            parent_id: Some(fixture.root_item),
            name: "b.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: op,
            content_version_id: Some(version),
            deleted: false,
            content_operation: op,
            location_operation: op,
            deletion_operation: None,
        };
        let historical = ItemRecord {
            item_id: tombstone_id,
            parent_id: Some(fixture.root_item),
            name: "b.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: OperationId::new(),
            content_version_id: Some(VersionId::new()),
            deleted: true,
            content_operation: OperationId::new(),
            location_operation: OperationId::new(),
            deletion_operation: Some(OperationId::new()),
        };
        let committed = view(vec![
            root_state(fixture.root_item),
            file_state(&renamed, Sha256Digest::of(b"old!"), 4),
            file_state(&historical, Sha256Digest::of(b"gone"), 4),
        ]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // Fresh Hub bytes at the shared path carry the live renamed item's
        // identity — never the tombstone's.
        remote.bucket.put("b.txt", b"hub!");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let adopted = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "b.txt")
            .expect("the Hub content joins the catalog");
        assert_eq!(
            adopted.record.item_id, live_id,
            "the live occupant is preferred"
        );
        assert_ne!(adopted.record.item_id, tombstone_id);
        fixture.state.close().await.unwrap();
    }

    /// Recovery after the publishing device goes offline: shared intent lets
    /// a second device settle exactly the committed item/version/operation,
    /// then use the verified destination guard for its own next replacement.
    #[tokio::test]
    async fn second_device_settles_exact_commit_and_publishes_next_replacement() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);

        // Device A publishes its local edit and commits it — then goes
        // offline before settling the shared record.
        let object = seed_payload(&remote.bucket, b"ours!");
        let version = VersionId::new();
        let op = OperationId::new();
        let item_id = ItemId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item_id, root_item, "report.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object.clone(), "report.txt")],
        );
        let capture = staged_source(&fixture_a, object.key.upload_id(), b"ours!");
        let mut captured = BTreeMap::new();
        captured.insert(object.key.upload_id(), capture);
        let publication = publish_ordinary(
            &ctx_a,
            &root_a,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);

        // While the write is in flight and uncommitted, no device takes it
        // over: B observes the pending transition and leaves it alone.
        let in_flight = collect_ordinary(&ctx_b, &root_b).await.unwrap();
        assert!(
            in_flight.ops.is_empty(),
            "an in-flight write is never taken over"
        );
        assert!(in_flight.drift >= 1);
        assert!(
            agreement(&fixture_b, &path("report.txt"))
                .await
                .unwrap()
                .pending
                .is_some(),
            "the publisher's transition stays pending"
        );

        // A's `HEAD` commit lands (the exact committed operation/version
        // evidence) and A goes offline before settling.
        let committed = apply_ops(&root_a, &plan.remote_ops, &plan.versions).unwrap();
        let committed_b = apply_ops(&root_b, &plan.remote_ops, &plan.versions).unwrap();

        // B has no device-local staging from A. The shared intent names the
        // exact committed mutation, so B settles it without a user-key write.
        let writes_before = remote.bucket.writes().len();
        let settle = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        assert!(settle.ops.is_empty());
        assert_eq!(settle.drift, 0, "the exact intended landing settles");
        assert!(
            !remote.bucket.writes()[writes_before..]
                .iter()
                .any(|line| line.starts_with("ordinary ")),
            "recovery settles without touching user keys"
        );
        let record = agreement(&fixture_b, &path("report.txt")).await.unwrap();
        assert!(record.pending.is_none());
        match record.agreed {
            AgreedState::Present(content) => {
                assert_eq!(content.item_id, item_id);
                assert_eq!(content.version_id, version);
                assert_eq!(content.revision, op);
                assert_eq!(content.sha256, Sha256Digest::of(b"ours!"));
            }
            other => panic!("expected agreed present, got {other:?}"),
        }

        // The digest-proving settlement GET also froze B's replacement
        // guard. B publishes its next edit with If-Match on A's landed bytes.
        let next_object = seed_payload(&remote.bucket, b"next!");
        let next_version = VersionId::new();
        let next_operation = OperationId::new();
        let next_plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(
                    item_id,
                    root_item,
                    "report.txt",
                    next_version,
                    next_operation,
                ),
                change: ChangeKind::Content,
                old_revision: Some(op),
            }],
            vec![planned_version(
                next_version,
                next_object.clone(),
                "report.txt",
            )],
        );
        let mut captured_b = BTreeMap::new();
        captured_b.insert(
            next_object.key.upload_id(),
            staged_source(&fixture_b, next_object.key.upload_id(), b"next!"),
        );
        let settled_validator = remote.bucket.etag("report.txt");
        let replaced = publish_ordinary(
            &ctx_b,
            &committed_b,
            &next_plan.remote_ops,
            &next_plan.versions,
            &settle,
            &BTreeSet::new(),
            &captured_b,
        )
        .await
        .unwrap();
        assert_eq!(replaced.written, 1);
        assert!(
            remote.bucket.writes()[writes_before..].iter().any(|line| {
                line == &format!("ordinary report.txt replace:{settled_validator}")
            })
        );
        let committed_next =
            apply_ops(&committed_b, &next_plan.remote_ops, &next_plan.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_b, &committed_next)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        drop(committed);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// An interrupted recreated-name adoption replays exactly: the same
    /// catalog identity, version, display timestamp and immutable object —
    /// never a second mint of any of them.
    #[tokio::test]
    async fn an_interrupted_recreated_name_adoption_replays_the_same_identities() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_state = state_at(&committed, fixture.root_item, "docs");
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let derived_id = item.item_id;

        // The file moves to a new name: its identity travels with it.
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_state.item_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();

        // The user recreates the old name; the adoption is interrupted before
        // its commit and replays.
        remote.bucket.put("docs/old.txt", b"new!");
        let first = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(first.ops.len(), 1);
        assert_ne!(
            first.ops[0].record.item_id, derived_id,
            "a recreated name gets a fresh identity"
        );
        let replay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(replay.ops.len(), 1);
        assert_eq!(
            replay.ops[0].record.item_id, first.ops[0].record.item_id,
            "the replay never mints a second identity"
        );
        assert_eq!(
            replay.versions[0].version_id, first.versions[0].version_id,
            "the replay never mints a second version"
        );
        assert_eq!(
            replay.versions[0].display.modified_at, first.versions[0].display.modified_at,
            "the replay renders the exact same display timestamp"
        );
        assert_eq!(
            replay.versions[0].object, first.versions[0].object,
            "the replay re-emits the very same immutable bytes"
        );
        fixture.state.close().await.unwrap();
    }

    /// The staging directory is created before the very first ordinary
    /// download — a fresh workspace with no staging area never fails its
    /// first import.
    #[tokio::test]
    async fn the_first_ordinary_download_creates_its_staging_directory() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let staging_dir = fixture.directory.path().join("missing").join("staging");
        assert!(!staging_dir.exists(), "the staging area starts nonexistent");
        let ctx = OrdinaryContext {
            state: &fixture.account,
            remote: &remote,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item: fixture.root_item,
            binding: binding(&fixture),
            root: &fixture.root,
            staging_dir: &staging_dir,
            scheduler: &scheduler,
            writable: true,
            deferred_paths: BTreeSet::new(),
            local_paths: BTreeMap::new(),
            local_content: BTreeMap::new(),
            cancel: &cancel,
        };
        let root = view(vec![root_state(fixture.root_item)]);
        remote.bucket.put("x.txt", b"data");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("x.txt")).unwrap(),
            &(4, Sha256Digest::of(b"data")),
            "the first download stages into the created directory"
        );
        assert!(
            staging_dir.is_dir(),
            "the staging directory exists before the staged file"
        );
        fixture.state.close().await.unwrap();
    }

    /// A colliding directory component quarantines its whole cluster — the
    /// listed file, its implicit children and the committed directory's
    /// subtree — while unrelated ready work proceeds.
    #[tokio::test]
    async fn colliding_committed_directory_components_quarantine_the_cluster() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let a_id = ItemId::new();
        let child_id = ItemId::new();
        let op = OperationId::new();
        let version = VersionId::new();
        let child = ItemRecord {
            item_id: child_id,
            parent_id: Some(a_id),
            name: "child.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: op,
            content_version_id: Some(version),
            deleted: false,
            content_operation: op,
            location_operation: op,
            deletion_operation: None,
        };
        let committed = view(vec![
            root_state(fixture.root_item),
            ItemState::from_record(
                &directory_record(a_id, fixture.root_item, "a", OperationId::new()),
                None,
                None,
            )
            .unwrap(),
            file_state(&child, Sha256Digest::of(b"child"), 5),
        ]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // The Hub now holds a file at the committed directory's exact name,
        // plus unrelated work.
        remote.bucket.put("a", b"file");
        remote.bucket.put("w.txt", b"www");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            overlay.adopted.contains_key(&path("w.txt")),
            "unrelated ready work proceeds"
        );
        assert!(
            !overlay.adopted.contains_key(&path("a")),
            "the colliding file never joins"
        );
        assert!(
            !overlay.adopted.contains_key(&path("a/child.txt")),
            "the committed directory's subtree quarantines with its component"
        );
        assert!(overlay.drift >= 1);
        assert!(
            overlay
                .conflicts
                .iter()
                .any(|conflict| conflict.key.starts_with('a')),
            "the collision is surfaced at its exact path, got {:?}",
            overlay.conflicts
        );
        assert_eq!(
            remote.bucket.bytes_of("a").unwrap(),
            b"file",
            "nothing is rewritten"
        );
        fixture.state.close().await.unwrap();
    }

    /// A collected file/directory collision also blocks local work that was
    /// absent from both inventories, plus cleanup beneath the component.
    #[tokio::test]
    async fn quarantined_components_block_publication_and_cleanup_not_unrelated_work() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let folder_id = ItemId::new();
        let old_id = ItemId::new();
        let old_operation = OperationId::new();
        let old_record = file_record(
            old_id,
            folder_id,
            "old.txt",
            VersionId::new(),
            old_operation,
        );
        let committed = view(vec![
            root_state(fixture.root_item),
            ItemState::from_record(
                &directory_record(folder_id, fixture.root_item, "folder", OperationId::new()),
                None,
                None,
            )
            .unwrap(),
            file_state(&old_record, Sha256Digest::of(b"old!"), 4),
        ]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // The Hub file collides with the committed directory. The old child
        // is present so an unguarded cleanup would install a manual removal;
        // the new local child below is absent from both inventories.
        remote.bucket.put("folder", b"hub");
        remote.bucket.put("folder/old.txt", b"old!");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(overlay.quarantined.contains(&path("folder")));
        assert!(!overlay.adopted.contains_key(&path("folder/old.txt")));

        let new_version = VersionId::new();
        let unrelated_version = VersionId::new();
        let new_operation = OperationId::new();
        let unrelated_operation = OperationId::new();
        let delete_operation = OperationId::new();
        let old = state_at(&committed, fixture.root_item, "folder/old.txt");
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        folder_id,
                        "new.txt",
                        new_version,
                        new_operation,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: ItemRecord {
                        deleted: true,
                        item_revision: delete_operation,
                        deletion_operation: Some(delete_operation),
                        ..old.to_record()
                    },
                    change: ChangeKind::Deletion,
                    old_revision: Some(old.item_revision),
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        fixture.root_item,
                        "unrelated.txt",
                        unrelated_version,
                        unrelated_operation,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(
                    new_version,
                    seed_payload(&remote.bucket, b"blocked"),
                    "new.txt",
                ),
                planned_version(
                    unrelated_version,
                    seed_payload(&remote.bucket, b"ready"),
                    "unrelated.txt",
                ),
            ],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();

        assert_eq!(publication.written, 1);
        assert_eq!(publication.unlanded, 1);
        assert_eq!(publication.cleanup_unlanded, 1);
        assert_eq!(publication.manual, 0);
        let writes = remote.bucket.writes();
        assert_eq!(
            writes,
            vec!["ordinary unrelated.txt create".to_owned()],
            "no PUT may collide with the quarantined component"
        );
        assert_eq!(remote.bucket.bytes_of("folder").unwrap(), b"hub");
        assert!(remote.bucket.bytes_of("folder/new.txt").is_none());
        assert_eq!(remote.bucket.bytes_of("unrelated.txt").unwrap(), b"ready");
        assert!(
            remote
                .read_sync_record(&path("folder/old.txt"), &cancel)
                .await
                .unwrap()
                .is_none(),
            "quarantine blocks installation of the colliding cleanup"
        );
        fixture.state.close().await.unwrap();
    }

    /// With the supplemental transport unavailable, the native read-only
    /// content identity (or the recorded digest evidence) distinguishes
    /// unchanged from same-size changed bytes — with zero writes.
    #[tokio::test]
    async fn native_content_identity_distinguishes_unchanged_from_same_size_changes() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "x.txt", b"AAAA").await;
        // The committed version record binds the digest to the content
        // identity the service reports.
        let version = state_at(&committed, fixture.root_item, "x.txt")
            .content_version_id
            .unwrap();
        let object = seed_payload(&remote.bucket, b"AAAA");
        seed_version(&remote.bucket, fixture.workspace, version, &object, "x.txt");
        let writes_after_settle = remote.bucket.writes().len();

        // The supplemental transport dies: a read-only pass still knows the
        // unchanged bytes from their native content identity alone — even
        // after a same-bytes re-upload changed the listing stamp.
        remote.bucket.put("x.txt", b"AAAA");
        remote.bucket.deny_supplemental();
        let readonly = context(&fixture, &remote, &scheduler, &cancel, false);
        let settled = collect_ordinary(&readonly, &committed).await.unwrap();
        assert_eq!(
            settled.drift, 0,
            "unchanged bytes are known by their content identity"
        );
        assert_eq!(
            remote.bucket.writes().len(),
            writes_after_settle,
            "zero writes run"
        );

        // A same-size change carries a different identity: it is never
        // mistaken for unchanged — still with zero writes.
        remote.bucket.put("x.txt", b"BBBB");
        let changed = collect_ordinary(&readonly, &committed).await.unwrap();
        assert!(
            changed.drift >= 1,
            "same-size changed bytes are distinguished"
        );
        assert_eq!(
            remote.bucket.writes().len(),
            writes_after_settle,
            "zero writes run"
        );

        // With no identity reported, the recorded digest evidence — the exact
        // listing state the proof relied on — decides: an unchanged listing is
        // settled, a same-size edit changes that state and drifts.
        let fixture2 = connection_fixture().await;
        let remote2 = EngineRemote::default();
        let root2 = view(vec![root_state(fixture2.root_item)]);
        let ctx2 = context(&fixture2, &remote2, &scheduler, &cancel, true);
        let committed2 = adopt(&fixture2, &ctx2, &remote2, &root2, "x.txt", b"AAAA").await;
        remote2.bucket.deny_supplemental();
        remote2.bucket.strip_content_id_of("x.txt");
        let readonly2 = context(&fixture2, &remote2, &scheduler, &cancel, false);
        let settled2 = collect_ordinary(&readonly2, &committed2).await.unwrap();
        assert_eq!(
            settled2.drift, 0,
            "the recorded stamp evidence proves the unchanged bytes"
        );
        remote2.bucket.put("x.txt", b"BBBB");
        remote2.bucket.strip_content_id_of("x.txt");
        let changed2 = collect_ordinary(&readonly2, &committed2).await.unwrap();
        assert!(
            changed2.drift >= 1,
            "a same-size edit changes the recorded state"
        );
        fixture.state.close().await.unwrap();
        fixture2.state.close().await.unwrap();
    }

    /// A vanished rename destination withdraws its removal instruction: the
    /// user is never told to remove content that is no longer safe elsewhere.
    #[tokio::test]
    async fn a_vanished_rename_destination_withdraws_the_removal_instruction() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_id = state_at(&committed, fixture.root_item, "docs").item_id;
        let item = state_at(&committed, fixture.root_item, "docs/old.txt");
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let before = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        assert!(
            before.pending.unwrap().manual_action.is_some(),
            "the cleanup is instructed"
        );

        // The destination disappears in the Hub: the instruction is withdrawn
        // after revalidation — never retained on a dead premise.
        remote.bucket.direct_delete("docs/new.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let record = agreement(&fixture, &path("docs/old.txt")).await.unwrap();
        let pending = record
            .pending
            .expect("the cleanup transition stays recorded");
        assert_eq!(pending.kind, TransitionKind::RenameCleanup);
        assert!(
            pending.manual_action.is_none(),
            "the removal instruction is withdrawn when its premise dies"
        );
        assert!(overlay.drift >= 1);
        assert_eq!(
            remote.bucket.bytes_of("docs/old.txt").unwrap(),
            b"old!",
            "the old name keeps its bytes: they are the only copy again"
        );
        fixture.state.close().await.unwrap();
    }

    /// Staged snapshots abandoned during import verification retire — an
    /// edit between the download and the verification GETs and an error exit
    /// alike — so no staged bytes are ever orphaned.
    #[tokio::test]
    async fn abandoned_import_snapshots_retire_during_verification() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // An edit lands between the download and the verification GETs: the
        // first staged take is abandoned and retired, the second imports.
        remote.bucket.put("a.txt", b"XXXX");
        remote.bucket.reupload_verify_of("a.txt", b"YYYY");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")).unwrap(),
            &(4, Sha256Digest::of(b"YYYY")),
            "the verified current bytes are imported"
        );
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        let released: Vec<_> = snapshots
            .iter()
            .filter(|snapshot| matches!(snapshot.status, hfdrive_state::SnapshotStatus::Released))
            .collect();
        assert_eq!(
            released.len(),
            1,
            "the abandoned take retires: {snapshots:?}"
        );

        // An error exit during verification retires its staged take too.
        let root2 = view(vec![root_state(fixture.root_item)]);
        remote.bucket.put("b.txt", b"bbbb");
        remote.bucket.poison_verify_of("b.txt");
        let failed = collect_ordinary(&ctx, &root2).await;
        assert!(
            matches!(
                failed,
                Err(OrdinaryError::Remote(RemoteError::InvalidResponse))
            ),
            "a malformed verification answer stays hard damage"
        );
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        let live: Vec<_> = snapshots
            .iter()
            .filter(|snapshot| !matches!(snapshot.status, hfdrive_state::SnapshotStatus::Released))
            .collect();
        assert_eq!(
            live.len(),
            1,
            "only the first import's staged bytes remain, the rest retire: {snapshots:?}"
        );
        fixture.state.close().await.unwrap();
    }

    /// Loading a remotely settled record retires the local staging that no
    /// longer owns the pending operation: its staged bytes are released.
    #[tokio::test]
    async fn loading_a_settled_record_retires_dead_local_staging() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);

        // A imports and stages: the durable evidence names its staged take.
        remote.bucket.put("a.txt", b"data");
        let overlay = collect_ordinary(&ctx_a, &root).await.unwrap();
        assert_eq!(overlay.versions.len(), 1);
        let staged = fixture_a
            .account
            .list_snapshots(fixture_a.connection)
            .await
            .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(!matches!(
            staged[0].status,
            hfdrive_state::SnapshotStatus::Released
        ));
        let staged_file = staged[0].path.clone();

        // A peer settles the shared record (its own mirror is clean).
        let binding_b = binding(&fixture_b);
        let proved = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path("a.txt"),
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let content = AgreedContent {
            size: 4,
            sha256: Sha256Digest::of(b"data"),
            validator: remote.bucket.etag("a.txt"),
            item_id: overlay.ops[0].record.item_id,
            version_id: overlay.versions[0].version_id,
            revision: OperationId::new(),
        };
        ordinary_agreement::settle_present(
            &ordinary_agreement::AgreementContext::new(
                &fixture_b.account,
                &remote,
                fixture_b.connection,
                &cancel,
            ),
            &binding_b,
            &path("a.txt"),
            &proved,
            &content,
            None,
        )
        .await
        .unwrap();

        // A's next load sees the remotely settled record: its staging no
        // longer owns the pending operation and retires.
        let work = ordinary_agreement::load(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding(&fixture_a),
            &path("a.txt"),
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            work.staging.is_none(),
            "the dead staging evidence is dropped"
        );
        let snapshots = fixture_a
            .account
            .list_snapshots(fixture_a.connection)
            .await
            .unwrap();
        assert!(
            snapshots
                .iter()
                .all(|snapshot| matches!(snapshot.status, hfdrive_state::SnapshotStatus::Released)),
            "the orphaned staged snapshot retires: {snapshots:?}"
        );
        assert!(
            !staged_file.exists(),
            "the staged bytes are physically released"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// A valid long Unicode path records its manual cleanup instruction: the
    /// stored marker never embeds the path, and the rendered instruction
    /// carries it in full.
    #[tokio::test]
    async fn manual_cleanup_instructions_accept_valid_long_unicode_paths() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let long = format!("{}-итог.txt", "фото-отпуск".repeat(12));
        let renamed = format!("{}-новое.txt", "фото-отпуск".repeat(12));
        let committed = adopt(&fixture, &ctx, &remote, &root, &long, b"old!").await;
        let item = state_at(&committed, fixture.root_item, &long);
        let object = seed_payload(&remote.bucket, b"old!");
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(fixture.root_item),
                    name: renamed.clone(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: item.content_version_id,
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                &renamed,
            )],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.manual, 1,
            "the long path records its cleanup instruction"
        );
        let record = agreement(&fixture, &path(&long)).await.unwrap();
        let rendered =
            crate::sync::ordinary_work::manual_instruction(&record).expect("an exact instruction");
        assert!(
            rendered.contains(&long),
            "the full long path renders: {rendered}"
        );
        assert!(
            rendered.contains(&renamed),
            "the full destination renders: {rendered}"
        );
        let pending = record.pending.expect("a recorded cleanup transition");
        assert_eq!(
            pending.manual_action.as_deref(),
            Some(crate::sync::ordinary_work::MANUAL_REMOVE_OLD_NAME),
            "the stored marker never embeds the path"
        );
        fixture.state.close().await.unwrap();
    }

    /// A settled tombstone frees its name: a child upload builds a live
    /// directory identity beside the historical tombstone — a deleted file
    /// never reserves a directory name forever.
    #[tokio::test]
    async fn a_settled_tombstone_frees_the_directory_name_for_a_child_upload() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // A file is adopted, then removed through the Hub and settled.
        let committed = adopt(&fixture, &ctx, &remote, &root, "a", b"bye!").await;
        let tombstone_id = state_at(&committed, fixture.root_item, "a").item_id;
        remote.bucket.direct_delete("a");
        let removal = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(removal.ops.iter().any(|op| op.record.deleted));
        let committed = apply_ops(&committed, &removal.ops, &removal.versions).unwrap();
        let settle = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let record = agreement(&fixture, &path("a")).await.unwrap();
        assert!(record.pending.is_none());
        assert!(matches!(record.agreed, AgreedState::Deleted(_)));

        // A child upload under the freed name: the directory is a fresh live
        // identity beside the settled tombstone.
        remote.bucket.put("a/b.txt", b"child");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            overlay.conflicts.is_empty(),
            "a freed name never collides, got {:?}",
            overlay.conflicts
        );
        let directory = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "a")
            .expect("the freed name becomes a live directory");
        assert_eq!(directory.record.kind, ItemKind::Directory);
        assert!(!directory.record.deleted);
        assert_ne!(
            directory.record.item_id, tombstone_id,
            "the dead file's identity never becomes the directory's"
        );
        let child = overlay
            .ops
            .iter()
            .find(|op| op.record.name == "b.txt")
            .expect("the child upload joins the catalog");
        assert_eq!(child.record.parent_id, Some(directory.record.item_id));
        // The merged namespace is valid: the settled tombstone keeps its
        // history and the child lives under the fresh live directory.
        let merged = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let live_directory = merged
            .get(directory.record.item_id)
            .expect("the live directory exists");
        assert_eq!(live_directory.kind, ItemKind::Directory);
        assert!(!live_directory.deleted);
        let historical = merged
            .get(tombstone_id)
            .expect("the tombstone keeps its history");
        assert!(historical.deleted);
        assert_eq!(historical.kind, ItemKind::File);
        let child_state = merged.get(child.record.item_id).expect("the child exists");
        assert_eq!(child_state.parent_id, Some(directory.record.item_id));
        assert_eq!(child_state.content_sha256, Some(Sha256Digest::of(b"child")));
        fixture.state.close().await.unwrap();
    }

    // -----------------------------------------------------------------------
    // Publication review regressions: conflict-copy planning failures in the
    // replacement barrier, peer in-flight preservation at creates, canonical
    // immutable replay, peer move merge and no-PUT identity advancement
    // -----------------------------------------------------------------------

    /// A conflict copy whose planning fails — its key is unavailable this
    /// round — is as unproven as a create that did not land: the failure is
    /// carried into the replacement barrier and no source is ever replaced
    /// while the preserved copy could still be lost.
    #[tokio::test]
    async fn an_unavailable_copy_key_blocks_every_replacement_put() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"lose").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // The preserved conflict copy of the losing claim plus the winning
        // replacement of its source.
        let copy_version = VersionId::new();
        let copy_op = OperationId::new();
        let win_version = VersionId::new();
        let win_op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(
                        item.item_id,
                        fixture.root_item,
                        "a.txt",
                        win_version,
                        win_op,
                    ),
                    change: ChangeKind::Content,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        fixture.root_item,
                        "a (conflict 1234567890ab).txt",
                        copy_version,
                        copy_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(win_version, seed_payload(&remote.bucket, b"win!"), "a.txt"),
                planned_version(
                    copy_version,
                    seed_payload(&remote.bucket, b"lose"),
                    "a (conflict 1234567890ab).txt",
                ),
            ],
        );
        let guard_overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"lose"),
            remote.bucket.etag("a.txt"),
        );

        // The copy key cannot even be read this round: its planning fails.
        remote.bucket.deny_read_of("a (conflict 1234567890ab).txt");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.written, 0,
            "no replacement PUT runs while the copy is unproven"
        );
        assert!(publication.unlanded >= 1);
        let writes = remote.bucket.writes();
        assert!(
            !writes
                .iter()
                .any(|line| line.starts_with("ordinary a.txt ")),
            "a source is never replaced while its preserved copy is unproven, got {writes:?}"
        );
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"lose");
        assert!(
            remote
                .bucket
                .bytes_of("a (conflict 1234567890ab).txt")
                .is_none()
        );
        fixture.state.close().await.unwrap();
    }

    /// A stale agreement at the copy's record is carried into the replacement
    /// barrier exactly like an unavailable key: the unproven copy blocks every
    /// replacement PUT.
    #[tokio::test]
    async fn a_stale_copy_agreement_blocks_every_replacement_put() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"lose").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        let copy_version = VersionId::new();
        let copy_op = OperationId::new();
        let win_version = VersionId::new();
        let win_op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(
                        item.item_id,
                        fixture.root_item,
                        "a.txt",
                        win_version,
                        win_op,
                    ),
                    change: ChangeKind::Content,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        fixture.root_item,
                        "a (conflict 1234567890ab).txt",
                        copy_version,
                        copy_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(win_version, seed_payload(&remote.bucket, b"win!"), "a.txt"),
                planned_version(
                    copy_version,
                    seed_payload(&remote.bucket, b"lose"),
                    "a (conflict 1234567890ab).txt",
                ),
            ],
        );
        let guard_overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"lose"),
            remote.bucket.etag("a.txt"),
        );

        // The copy's bytes sit at its key, but every record CAS of the copy
        // path loses its race: the copy cannot be proven this round.
        remote.bucket.put("a (conflict 1234567890ab).txt", b"lose");
        remote
            .bucket
            .race_record_of("a (conflict 1234567890ab).txt");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard_overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            publication.written, 0,
            "a stale agreement blocks the replacement too"
        );
        assert!(publication.unlanded >= 1);
        let writes = remote.bucket.writes();
        assert!(
            !writes
                .iter()
                .any(|line| line.starts_with("ordinary a.txt ")),
            "a stale copy agreement still blocks the source's replacement, got {writes:?}"
        );
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"lose");
        fixture.state.close().await.unwrap();
    }

    /// A guarded create never supersedes a peer's in-flight agreement: the
    /// create PUT is attempted and may get 412, but the peer's recovery
    /// record — its exact durable transition — stays intact.
    #[tokio::test]
    async fn a_create_never_supersedes_a_peers_in_flight_agreement() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let path = path("a.txt");
        let binding_b = binding(&fixture_b);

        // The peer records its own in-flight publication at the path and goes
        // offline before its effect lands.
        remote.bucket.put("a.txt", b"other");
        let item_b = ItemId::new();
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            None,
            item_b,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 6,
                sha256: Sha256Digest::of(b"theirs"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_record = work_b.record.clone();
        let peer_operation = peer_record.pending.as_ref().unwrap().operation_id;

        // Device A plans a create at the same key with no frozen guard of its
        // own and loses it: the create PUT gets 412.
        let root_a = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let object = seed_payload(&remote.bucket, b"ours!");
        let version = VersionId::new();
        let op = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(ItemId::new(), root_item, "a.txt", version, op),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "a.txt")],
        );
        let publication = publish_ordinary(
            &ctx_a,
            &root_a,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 0);
        assert_eq!(publication.unlanded, 1);
        assert_eq!(publication.conflicts.len(), 1);
        let writes = remote.bucket.writes();
        assert!(
            writes.contains(&"ordinary a.txt create".to_owned()),
            "the guarded create is attempted and loses its guard, got {writes:?}"
        );
        assert_eq!(
            remote.bucket.bytes_of("a.txt").unwrap(),
            b"other",
            "the peer's bytes are never overwritten"
        );

        // The peer's recovery record — its exact transition — stays intact.
        let shared = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding_b,
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            shared.record, peer_record,
            "the peer's in-flight record is never superseded by the create"
        );
        let pending = shared
            .record
            .pending
            .expect("the peer's transition survives");
        assert_eq!(pending.operation_id, peer_operation);
        assert_eq!(
            pending.desired,
            DesiredState::Content {
                size: 6,
                sha256: Sha256Digest::of(b"theirs")
            }
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// A renamed file's replayed transition reuses the canonical immutable
    /// version metadata: the old version ID is never emitted under the new
    /// display name — the re-emitted record is byte-identical to the
    /// immutable record and passes its conflict check.
    #[tokio::test]
    async fn a_renamed_files_replay_reuses_the_canonical_immutable_version_metadata() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let version = item.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"old!");
        seed_version(&remote.bucket, fixture.workspace, version, &object, "a.txt");

        // The batch renames the file; its content version is unchanged and
        // the rename lands at the new key before the `HEAD` race is lost.
        let op = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: op,
                    location_operation: op,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert_eq!(remote.bucket.bytes_of("b.txt").unwrap(), b"old!");

        // The `HEAD` commit loses its race: the next round replays the exact
        // mutation from the durable evidence.
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let replayed = overlay
            .ops
            .iter()
            .find(|op| op.record.item_id == item.item_id)
            .expect("the landed rename re-emits its exact mutation");
        assert_eq!(replayed.record.name, "b.txt");
        assert_eq!(replayed.record.content_version_id, Some(version));
        assert_eq!(replayed.record.item_revision, op);
        assert_eq!(overlay.versions.len(), 1);
        let replayed_version = &overlay.versions[0];
        assert_eq!(replayed_version.version_id, version);
        assert_ne!(
            replayed_version.display.name, "b.txt",
            "the old version ID never carries the new display name"
        );

        // The re-emitted immutable record is byte-identical to the canonical
        // one, so its conflict check passes.
        let candidate = hfdrive_core::format::VersionV1 {
            format: hfdrive_core::format::FORMAT_NAME.to_owned(),
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            workspace_id: fixture.workspace,
            version_id: version,
            object_key: replayed_version.object.key,
            size: replayed_version.object.size,
            sha256: replayed_version.object.sha256,
            xet_file_id: Some(replayed_version.object.xet_file_id.clone()),
            display: replayed_version.display.clone(),
        };
        let stored = remote
            .bucket
            .versions
            .lock()
            .unwrap()
            .get(&version.to_string())
            .cloned()
            .expect("the canonical immutable record exists");
        assert_eq!(
            hfdrive_core::format::to_version_bytes(&candidate).unwrap(),
            stored.to_vec(),
            "the replay renders the canonical immutable record byte for byte"
        );
        fixture.state.close().await.unwrap();
    }

    /// A peer's committed move survives the replay of an edit: the content
    /// mutation merges onto the identity's current committed location and the
    /// staged path's own bytes are preserved as ordinary content there — the
    /// moved item is never dragged back.
    #[tokio::test]
    async fn a_replayed_edit_merges_with_a_peers_committed_move() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);

        // The peer committed a move: the item now lives at "b.txt".
        let committed = adopt(&fixture, &ctx, &remote, &root, "b.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "b.txt");

        // This device's edit of the item — dispatched when the item still
        // lived at "a.txt" — landed at its key and lost its `HEAD` race.
        let edit_version = VersionId::new();
        let edit_op = OperationId::new();
        let object = seed_payload(&remote.bucket, b"new!");
        remote.bucket.put("a.txt", b"new!");
        let mut staging =
            ordinary_agreement::staging(OperationId::new(), object.key.upload_id(), edit_version);
        staging.item_id = Some(*item.item_id.as_uuid());
        staging.prior_path = Some("a.txt".to_owned());
        staging.object = Some(object.clone());
        staging.validator = Some(remote.bucket.etag("a.txt"));
        staging.display_time = Some("2026-12-03T00:00:00Z".to_owned());
        staging.display_name = Some("a.txt".to_owned());
        staging.catalog_operation = Some(*edit_op.as_uuid());
        ordinary_agreement::record_pending(
            &fixture.account,
            &remote,
            fixture.connection,
            &binding(&fixture),
            &path("a.txt"),
            None,
            item.item_id,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"new!"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"new!"),
                    object.key.upload_id(),
                )),
                destination: None,
            },
            None,
            Some(staging),
            None,
            &cancel,
        )
        .await
        .unwrap();

        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        let merged = overlay
            .ops
            .iter()
            .find(|op| op.record.item_id == item.item_id)
            .expect("the edit merges onto the moved item");
        assert_eq!(
            merged.record.name, "b.txt",
            "the peer's committed move is never undone"
        );
        assert_eq!(merged.record.parent_id, Some(fixture.root_item));
        assert_eq!(merged.record.content_version_id, Some(edit_version));
        assert_eq!(
            merged.record.location_operation, item.location_operation,
            "the peer's move stays the location's author"
        );

        // The moved item keeps its identity and location and carries the
        // edit's content; the staged path's own bytes survive as ordinary
        // content at that exact path, never as a drag-back of the moved item.
        let next = apply_ops(&committed, &overlay.ops, &overlay.versions).unwrap();
        let moved = state_at(&next, fixture.root_item, "b.txt");
        assert_eq!(moved.item_id, item.item_id);
        assert_eq!(moved.content_sha256, Some(Sha256Digest::of(b"new!")));
        let leftover = state_at(&next, fixture.root_item, "a.txt");
        assert_ne!(
            leftover.item_id, item.item_id,
            "the moved item never returns to its old name"
        );
        assert_eq!(leftover.content_sha256, Some(Sha256Digest::of(b"new!")));
        fixture.state.close().await.unwrap();
    }

    /// Equal bytes under another catalog identity advance the agreement
    /// through a no-PUT transition: nothing is rewritten at the key, and
    /// subsequent collection and edits stop rejecting the old agreement.
    #[tokio::test]
    async fn equal_bytes_with_a_new_identity_advance_the_agreement() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"data").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");

        // A local delete + recreate of the same content: a new catalog
        // identity and a new content version over the very same bytes.
        let del_op = OperationId::new();
        let create_op = OperationId::new();
        let new_version = VersionId::new();
        let new_item = ItemId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: ItemRecord {
                        item_id: item.item_id,
                        parent_id: item.parent_id,
                        name: item.name.clone(),
                        kind: item.kind,
                        item_revision: del_op,
                        content_version_id: item.content_version_id,
                        deleted: true,
                        content_operation: item.content_operation,
                        location_operation: item.location_operation,
                        deletion_operation: Some(del_op),
                    },
                    change: ChangeKind::Deletion,
                    old_revision: Some(item.item_revision),
                },
                RemoteOp {
                    record: file_record(
                        new_item,
                        fixture.root_item,
                        "a.txt",
                        new_version,
                        create_op,
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![planned_version(
                new_version,
                seed_payload(&remote.bucket, b"data"),
                "a.txt",
            )],
        );
        let before = remote.bucket.writes().len();
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 0, "equal bytes never re-PUT");
        assert_eq!(publication.unchanged, 1);
        assert_eq!(
            remote.bucket.writes().len(),
            before,
            "the no-PUT transition touches no user key"
        );
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        let pending = record
            .pending
            .expect("the new binding records a no-PUT transition");
        assert_eq!(
            pending.desired,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data")
            }
        );

        // Once the plan commits, the transition settles against the committed
        // catalog and the agreement binds the new identity.
        let next = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let settle = collect_ordinary(&ctx, &next).await.unwrap();
        assert!(
            settle.ops.is_empty(),
            "the settled pass plans nothing further"
        );
        let record = agreement(&fixture, &path("a.txt")).await.unwrap();
        assert!(record.pending.is_none());
        match record.agreed {
            AgreedState::Present(content) => {
                assert_eq!(
                    content.item_id, new_item,
                    "the agreement advances to the new identity"
                );
                assert_eq!(content.version_id, new_version);
            }
            agreed => panic!("the settled record carries the content: {agreed:?}"),
        }

        // Subsequent collection no longer rejects the old agreement.
        let again = collect_ordinary(&ctx, &next).await.unwrap();
        assert!(
            again.replan.is_empty(),
            "the advanced agreement is never re-rejected"
        );
        assert_eq!(again.drift, 0);
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn adoption_journals_staged_source_before_pending_cas_and_reopens() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let path = path("a.txt");
        remote.bucket.put("a.txt", b"data");

        // Stage and journal exactly as the adoption does, then dispatch only
        // the shared CAS. Omitting the normal mirror update models a process
        // stop at the crash boundary.
        let snapshot_id = SnapshotId::new();
        let staged_path = ordinary_agreement::staged_path(fixture.directory.path(), snapshot_id);
        std::fs::write(&staged_path, b"data").unwrap();
        fixture
            .account
            .begin_snapshot(fixture.connection, snapshot_id, staged_path.clone())
            .await
            .unwrap();
        fixture
            .account
            .complete_snapshot(
                fixture.connection,
                snapshot_id,
                4,
                Sha256Digest::of(b"data"),
            )
            .await
            .unwrap();
        let operation = OperationId::new();
        let upload = UploadId::new();
        let version = VersionId::new();
        let item = ItemId::new();
        let mut staging = ordinary_agreement::staging(operation, upload, version);
        staging.snapshot_id = Some(*snapshot_id.as_uuid());
        staging.item_id = Some(*item.as_uuid());
        staging.display_time = Some("2026-12-03T00:00:00Z".to_owned());
        staging.display_name = Some("a.txt".to_owned());
        let observed = ctx
            .remote
            .observe_ordinary(&path, ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        staging.validator = Some(observed.validator.clone());
        let pending = PendingTransition {
            operation_id: operation,
            kind: TransitionKind::Adopt,
            desired: DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            evidence: TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload,
                )),
                destination: Some(ordinary_agreement::destination(
                    &observed,
                    Sha256Digest::of(b"data"),
                )),
            },
            intent: Some(hfdrive_core::path_agreement::TransitionIntent {
                item_id: item,
                version_id: version,
                catalog_operation: operation,
            }),
            manual_action: None,
        };
        let record = ordinary_agreement::next_record(
            None,
            &path,
            &binding(&fixture),
            AgreedState::Deleted(AgreedDeletion {
                item_id: item,
                revision: operation,
            }),
            Some(pending),
        )
        .unwrap();
        ordinary_agreement::journal_transition(
            &fixture.account,
            fixture.connection,
            &path,
            None,
            &record,
            &staging,
        )
        .await
        .unwrap();
        let local = fixture
            .account
            .path_agreement(fixture.connection, path.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(local.row.staging_json.is_some());
        assert!(
            hfdrive_core::path_agreement::from_bytes(local.row.record_json.as_bytes())
                .unwrap()
                .pending
                .is_none(),
            "the pre-CAS journal never claims the remote pending record landed"
        );
        remote
            .write_sync_record(
                &path,
                OrdinaryGuard::Create,
                Bytes::from(hfdrive_core::path_agreement::to_bytes(&record).unwrap()),
                &cancel,
            )
            .await
            .unwrap();

        // Reopening binds the remote operation to the already-journaled
        // snapshot: the same adoption and version complete without a fresh
        // download or a second staged source.
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(overlay.versions.len(), 1);
        assert_eq!(overlay.versions[0].version_id, version);
        assert_eq!(overlay.versions[0].object.key.upload_id(), upload);
        assert_eq!(
            overlay.adopted.get(&path),
            Some(&(4, Sha256Digest::of(b"data")))
        );
        assert_eq!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .len(),
            1
        );
        let committed = apply_ops(&root, &overlay.ops, &overlay.versions).unwrap();
        let settled = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(settled.ops.is_empty());
        assert!(agreement(&fixture, &path).await.unwrap().pending.is_none());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn equal_bytes_across_head_do_not_settle_a_different_version() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let root_b = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let ctx_b = context(&fixture_b, &remote, &scheduler, &cancel, true);
        let path = path("a.txt");
        let item = ItemId::new();
        let object = seed_payload(&remote.bucket, b"same");
        let version_a = VersionId::new();
        let op_a = OperationId::new();
        let plan_a = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item, root_item, "a.txt", version_a, op_a),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version_a, object.clone(), "a.txt")],
        );
        let mut captured = BTreeMap::new();
        captured.insert(
            object.key.upload_id(),
            staged_source(&fixture_a, object.key.upload_id(), b"same"),
        );
        assert_eq!(
            publish_ordinary(
                &ctx_a,
                &root_a,
                &plan_a.remote_ops,
                &plan_a.versions,
                &OrdinaryOverlay::default(),
                &BTreeSet::new(),
                &captured,
            )
            .await
            .unwrap()
            .written,
            1
        );

        // A different HEAD carries equal bytes under another version and
        // operation. B has no local evidence authorizing it to settle A's
        // transition to that merely equal state.
        let version_b = VersionId::new();
        let op_b = OperationId::new();
        let plan_b = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item, root_item, "a.txt", version_b, op_b),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(version_b, object, "a.txt")],
        );
        let committed_b = apply_ops(&root_b, &plan_b.remote_ops, &plan_b.versions).unwrap();
        let unproven = collect_ordinary(&ctx_b, &committed_b).await.unwrap();
        assert!(unproven.drift >= 1);
        assert!(
            agreement(&fixture_b, &path)
                .await
                .unwrap()
                .pending
                .is_some()
        );

        // A replays its intended version instead of settling version B.
        let replay = collect_ordinary(&ctx_a, &committed_b).await.unwrap();
        let recovered = replay
            .ops
            .iter()
            .find(|op| op.record.item_id == item)
            .expect("the intended mutation is replayed");
        assert_eq!(recovered.record.content_version_id, Some(version_a));
        assert_eq!(recovered.record.item_revision, op_a);
        assert!(
            agreement(&fixture_a, &path)
                .await
                .unwrap()
                .pending
                .is_some()
        );
        let committed_a = apply_ops(&committed_b, &replay.ops, &replay.versions).unwrap();
        assert!(
            collect_ordinary(&ctx_a, &committed_a)
                .await
                .unwrap()
                .ops
                .is_empty()
        );
        match agreement(&fixture_a, &path).await.unwrap().agreed {
            AgreedState::Present(content) => {
                assert_eq!(content.version_id, version_a);
                assert_eq!(content.revision, op_a);
            }
            other => panic!("expected the intended settled version, got {other:?}"),
        }
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn replanning_conflict_copy_closes_copy_first_barrier() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"lose").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let copy = path("a (conflict 1234567890ab).txt");
        let copy_version = VersionId::new();
        let win_version = VersionId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(
                        item.item_id,
                        fixture.root_item,
                        "a.txt",
                        win_version,
                        OperationId::new(),
                    ),
                    change: ChangeKind::Content,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(
                        ItemId::new(),
                        fixture.root_item,
                        copy.as_str(),
                        copy_version,
                        OperationId::new(),
                    ),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(win_version, seed_payload(&remote.bucket, b"win!"), "a.txt"),
                planned_version(
                    copy_version,
                    seed_payload(&remote.bucket, b"lose"),
                    copy.as_str(),
                ),
            ],
        );
        let mut overlay = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"lose"),
            remote.bucket.etag("a.txt"),
        );
        overlay.replan.insert(copy);
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert!(publication.unlanded >= 2);
        assert_eq!(publication.written, 0);
        assert!(
            !remote
                .bucket
                .writes()
                .iter()
                .any(|line| line.starts_with("ordinary a.txt ")),
            "an unproven conflict copy closes the barrier before every source PUT"
        );
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"lose");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn replacement_defers_without_overwriting_peer_pending_record() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let path = path("a.txt");
        remote.bucket.put("a.txt", b"old!");
        let item = ItemId::new();
        let old_version = VersionId::new();
        let old_operation = OperationId::new();
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            None,
            item,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 6,
                sha256: Sha256Digest::of(b"theirs"),
            },
            TransitionEvidence {
                candidate: None,
                destination: Some(DestinationEvidence {
                    size: 4,
                    sha256: Sha256Digest::of(b"old!"),
                    validator: remote.bucket.etag("a.txt"),
                }),
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_bytes = hfdrive_core::path_agreement::to_bytes(&work_b.record).unwrap();

        let old_record = file_record(item, root_item, "a.txt", old_version, old_operation);
        let committed = view(vec![
            root_state(root_item),
            file_state(&old_record, Sha256Digest::of(b"old!"), 4),
        ]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let new_version = VersionId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: file_record(item, root_item, "a.txt", new_version, OperationId::new()),
                change: ChangeKind::Content,
                old_revision: None,
            }],
            vec![planned_version(
                new_version,
                seed_payload(&remote.bucket, b"ours!"),
                "a.txt",
            )],
        );
        let publication = publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &frozen_overlay(
                &path,
                4,
                Sha256Digest::of(b"old!"),
                remote.bucket.etag("a.txt"),
            ),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(publication.written, 0);
        assert!(
            !remote
                .bucket
                .writes()
                .iter()
                .any(|line| line.starts_with("ordinary a.txt ")),
            "A defers before its replacement PUT or a misleading 412"
        );
        let shared = remote
            .read_sync_record(&path, &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.bytes.as_ref(), peer_bytes.as_slice());
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"old!");
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn directory_move_replay_reuses_parent_operation_after_lost_head() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "docs/old.txt", b"data").await;
        let docs = state_at(&committed, fixture.root_item, "docs");
        let child = state_at(&committed, fixture.root_item, "docs/old.txt");
        let version = child.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            version,
            &object,
            "old.txt",
        );
        let directory_operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "moved".to_owned(),
                    item_revision: directory_operation,
                    location_operation: directory_operation,
                    ..docs.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(docs.item_revision),
            }],
            vec![],
        );
        assert_eq!(
            publish_ordinary(
                &ctx,
                &committed,
                &plan.remote_ops,
                &plan.versions,
                &OrdinaryOverlay::default(),
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap()
            .written,
            1
        );
        let new_path = path("moved/old.txt");
        let pending = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &new_path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            pending.staging.as_ref().unwrap().ancestor_move.is_some(),
            "the ancestor dependency is durable before the lost HEAD"
        );

        // The ordinary copy landed but HEAD did not. Replay the actual parent
        // operation only; never invent a child mutation with equal revisions.
        let replay = collect_ordinary(&ctx, &committed).await.unwrap();
        let parent = replay
            .ops
            .iter()
            .find(|op| op.record.item_id == docs.item_id)
            .expect("the parent move is recovered");
        assert_eq!(parent.record.item_revision, directory_operation);
        assert_eq!(parent.old_revision, Some(docs.item_revision));
        assert!(
            !replay
                .ops
                .iter()
                .any(|op| op.record.item_id == child.item_id),
            "a child moved solely by its parent has no synthetic child delta"
        );
        assert!(replay.versions.is_empty());
        let next = apply_ops(&committed, &replay.ops, &replay.versions).unwrap();
        assert_eq!(
            state_at(&next, fixture.root_item, "moved/old.txt").item_id,
            child.item_id
        );
        assert!(collect_ordinary(&ctx, &next).await.unwrap().ops.is_empty());
        assert!(
            agreement(&fixture, &new_path)
                .await
                .unwrap()
                .pending
                .is_none()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_cleanup_reobserves_after_inventory_without_supplemental_or_writes() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed_a = adopt(&fixture_a, &ctx_a, &remote, &root_a, "a.txt", b"data").await;
        let item = state_at(&committed_a, root_item, "a.txt");
        let version = item.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(&remote.bucket, workspace, version, &object, "a.txt");
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed_b = apply_ops(&committed_a, &plan.remote_ops, &plan.versions).unwrap();
        let old_path = path("a.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        // The destination is present in inventory. It disappears only when
        // final source proof runs after the pending agreement has loaded.
        remote.bucket.delete_on_native_observation("a.txt", "b.txt");
        let writes_after_setup = remote.bucket.writes().len();
        remote.bucket.deny_supplemental();

        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        // Hold the first pass after mirroring the shared record but before
        // native verification. The shared evidence remains intact, while the
        // fresh device's status-visible row has no destructive instruction.
        let first = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            first
                .record
                .pending
                .as_ref()
                .unwrap()
                .manual_action
                .is_some(),
            "the shared cleanup marker remains the evidence being checked"
        );
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "a first-seen shared marker is not locally visible before proof"
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        // Reopening in the held interval (including after an interruption)
        // must preserve that local suppression until verification completes.
        let reopened = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(reopened.record.pending.unwrap().manual_action.is_some());
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );

        let overlay = collect_ordinary(&read_only, &committed_b).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(
            remote.bucket.bytes_of("b.txt").is_none(),
            "the destination disappeared after inventory and before final proof"
        );
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "an unverified destination suppresses the read-only instruction"
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty(),
            "the suppressed instruction leaves the status projection"
        );

        assert_eq!(
            remote.bucket.writes().len(),
            writes_after_setup,
            "native missing-destination suppression performs zero writes"
        );
        let shared_after = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(
            shared_before, shared_after,
            "read-only mode writes no shared CAS"
        );

        // Native evidence is content-bound at the destination too: recreating
        // a same-size name with different bytes must not expose the marker.
        remote.bucket.put("b.txt", b"DATA");
        collect_ordinary(&read_only, &committed_b).await.unwrap();
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "a same-size destination with another native identity stays suppressed"
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );

        remote.bucket.put("b.txt", b"data");
        collect_ordinary(&read_only, &committed_b).await.unwrap();
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some(),
            "a reproven destination restores the instruction locally"
        );
        assert_eq!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .len(),
            1
        );
        let shared_restored = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_restored);

        // Starting another reproof withdraws an already-visible marker before
        // the native request can block. The destination has disappeared, but
        // status must be safe throughout the source request as well as after
        // the unfinished destination verdict is known.
        remote.bucket.direct_delete("b.txt");
        remote.bucket.block_next_native_observation("a.txt");
        let collect = collect_ordinary(&read_only, &committed_b);
        let inspect = async {
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                remote.bucket.native_started.notified(),
            )
            .await
            .expect("the native source request starts");
            assert!(
                agreement(&fixture_b, &old_path)
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_none(),
                "an already-visible marker is hidden during native reproof"
            );
            assert!(
                fixture_b
                    .account
                    .list_pending_manual_path_agreements(fixture_b.connection, 10)
                    .await
                    .unwrap()
                    .is_empty()
            );
            remote.bucket.native_release.notify_one();
        };
        let (overlay, ()) = tokio::join!(collect, inspect);
        overlay.unwrap();
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none()
        );

        remote.bucket.put("b.txt", b"data");
        collect_ordinary(&read_only, &committed_b).await.unwrap();
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some(),
            "only a later complete positive proof restores the marker"
        );

        // The destination alone is insufficient: a same-size native identity
        // change at the source must withdraw the locally restored instruction.
        remote.bucket.put("a.txt", b"DATA");
        collect_ordinary(&read_only, &committed_b).await.unwrap();
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "source safety also requires native content-bound proof"
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let shared_source_changed = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_source_changed);
        assert_eq!(
            remote.bucket.writes().len(),
            writes_after_setup,
            "all read-only native cleanup verification performs zero writes"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn native_cleanup_proof_preserves_literal_percent_and_hash_paths() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let root = view(vec![root_state(root_item)]);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "100%.txt", b"data").await;
        let item = state_at(&committed, root_item, "100%.txt");
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(
            &remote.bucket,
            workspace,
            item.content_version_id.unwrap(),
            &object,
            "100%.txt",
        );
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "done#1.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let old_path = path("100%.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let writes_before = remote.bucket.writes().len();
        remote.bucket.deny_supplemental();
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);

        collect_ordinary(&read_only, &committed).await.unwrap();
        let local = agreement(&fixture_b, &old_path).await.unwrap();
        assert_eq!(
            local.pending.as_ref().unwrap().manual_action.as_deref(),
            Some(MANUAL_REMOVE_OLD_NAME)
        );
        assert_eq!(
            manual_instruction(&local).as_deref(),
            Some("Remove 100%.txt in the Hub: its content is already safe at done#1.txt.")
        );
        let shared_after = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_after);
        assert_eq!(remote.bucket.writes().len(), writes_before);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_staging_admission_rejects_oversize_download_and_restore() {
        let config = crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        };
        let scheduler = Scheduler::new(config);
        let cancel = CancellationToken::new();

        let download = connection_fixture().await;
        let remote = EngineRemote::default();
        let root = view(vec![root_state(download.root_item)]);
        let ctx = context(&download, &remote, &scheduler, &cancel, true);
        remote.bucket.put("large.txt", b"12345");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(overlay.ops.is_empty());
        assert!(overlay.versions.is_empty());
        assert!(
            download
                .account
                .list_snapshots(download.connection)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&download.account)
                .await
                .unwrap(),
            0
        );
        assert!(
            std::fs::read_dir(download.directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().and_then(|ext| ext.to_str()) != Some("snap")),
            "a refused ordinary download writes no staged bytes"
        );

        let restore = connection_fixture().await;
        let restore_remote = EngineRemote::default();
        let restore_root = view(vec![root_state(restore.root_item)]);
        let restore_ctx = context(&restore, &restore_remote, &scheduler, &cancel, true);
        let item = ItemId::new();
        let version = VersionId::new();
        let object = seed_payload(&restore_remote.bucket, b"12345");
        let plan = plan_for(
            restore.workspace,
            vec![RemoteOp {
                record: file_record(
                    item,
                    restore.root_item,
                    "restore.txt",
                    version,
                    OperationId::new(),
                ),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object, "restore.txt")],
        );
        let publication = publish_ordinary(
            &restore_ctx,
            &restore_root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::from([item]),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        assert_eq!(publication.written, 0);
        assert!(
            restore
                .account
                .list_snapshots(restore.connection)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            std::fs::read_dir(restore.directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().and_then(|ext| ext.to_str()) != Some("snap")),
            "a refused retained restore writes no staged bytes"
        );
        download.state.close().await.unwrap();
        restore.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn midstream_download_failure_restores_disk_and_live_occupancy() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"eight-bytes");
        remote.bucket.fail_stream_of("a.txt");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(overlay.ops.is_empty());
        assert!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .iter()
                .all(|snapshot| snapshot.status == hfdrive_state::SnapshotStatus::Released),
            "the pre-registered partial snapshot walks the release ladder"
        );
        assert!(
            std::fs::read_dir(fixture.directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().and_then(|ext| ext.to_str()) != Some("snap")),
            "the partial file is removed"
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            0
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn peer_cas_loss_releases_ready_adoption_snapshot_and_preserves_peer() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let path = path("a.txt");
        remote.bucket.put("a.txt", b"data");
        let upload_a = UploadId::new();
        let mut staging_a =
            ordinary_agreement::staging(OperationId::new(), upload_a, VersionId::new());
        let snapshot = stage_download(&ctx_a, &path, &mut staging_a).await.unwrap();
        let staged_file = snapshot.path.clone();
        assert!(staged_file.exists());

        let upload_b = UploadId::new();
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            None,
            ItemId::new(),
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload_b,
                )),
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                upload_b,
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_operation = work_b.record.pending.as_ref().unwrap().operation_id;
        let result = ordinary_agreement::record_pending(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding(&fixture_a),
            &path,
            None,
            ItemId::new(),
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload_a,
                )),
                destination: None,
            },
            None,
            Some(staging_a),
            None,
            &cancel,
        )
        .await;
        assert!(matches!(result, Err(OrdinaryError::Stale)));
        assert!(!staged_file.exists());
        assert!(
            fixture_a
                .account
                .list_snapshots(fixture_a.connection)
                .await
                .unwrap()
                .iter()
                .all(|snapshot| snapshot.status == hfdrive_state::SnapshotStatus::Released)
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture_a.account)
                .await
                .unwrap(),
            0
        );
        let shared = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = shared.record.pending.unwrap();
        assert_eq!(pending.operation_id, peer_operation);
        assert_eq!(
            pending.evidence.candidate.unwrap().upload_id,
            Some(upload_b),
            "the winning peer's evidence remains intact"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn rename_edit_cleanup_revalidates_final_digest_withdraws_and_restores() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let new_version = VersionId::new();
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: operation,
                    content_version_id: Some(new_version),
                    content_operation: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Content,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                new_version,
                seed_payload(&remote.bucket, b"new!"),
                "b.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let next = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let old_path = path("a.txt");
        let initial = agreement(&fixture, &old_path).await.unwrap();
        let proof = initial
            .pending
            .as_ref()
            .unwrap()
            .evidence
            .candidate
            .as_ref()
            .unwrap();
        assert_eq!(proof.sha256, Sha256Digest::of(b"new!"));
        assert!(initial.pending.unwrap().manual_action.is_some());

        remote.bucket.direct_delete("b.txt");
        let withdrawn = refresh_cleanup(&ctx, &next, &old_path).await;
        assert!(withdrawn.pending.unwrap().manual_action.is_none());

        // The old-name bytes at the destination are not the intended final
        // rename+edit bytes. Equal old digests must not restore the action.
        remote.bucket.put("b.txt", b"old!");
        let still_withdrawn = refresh_cleanup(&ctx, &next, &old_path).await;
        assert!(still_withdrawn.pending.unwrap().manual_action.is_none());

        remote.bucket.put("b.txt", b"new!");
        let restored = refresh_cleanup(&ctx, &next, &old_path).await;
        assert!(restored.pending.unwrap().manual_action.is_some());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn native_identity_overrides_equal_timestamp_and_lookup_failure_stays_pending() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "x.txt", b"AAAA").await;
        let version = state_at(&committed, fixture.root_item, "x.txt")
            .content_version_id
            .unwrap();
        let object = seed_payload(&remote.bucket, b"AAAA");
        seed_version(&remote.bucket, fixture.workspace, version, &object, "x.txt");
        remote.bucket.replace_preserving_stamp("x.txt", b"BBBB");
        let inspected = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            inspected.adopted.get(&path("x.txt")),
            Some(&(4, Sha256Digest::of(b"BBBB"))),
            "a different native ID is inspected despite equal size and stamp"
        );

        let read_fixture = connection_fixture().await;
        let read_remote = EngineRemote::default();
        let read_root = view(vec![root_state(read_fixture.root_item)]);
        let write_ctx = context(&read_fixture, &read_remote, &scheduler, &cancel, true);
        let read_committed = adopt(
            &read_fixture,
            &write_ctx,
            &read_remote,
            &read_root,
            "x.txt",
            b"AAAA",
        )
        .await;
        read_remote
            .bucket
            .replace_preserving_stamp("x.txt", b"BBBB");
        read_remote.bucket.deny_supplemental();
        // No version record is seeded: native version lookup fails. The
        // matching timestamp must not turn that failure into a match.
        let read_only = context(&read_fixture, &read_remote, &scheduler, &cancel, false);
        let pending = collect_ordinary(&read_only, &read_committed).await.unwrap();
        assert!(pending.drift >= 1);
        assert!(read_remote.bucket.writes().is_empty());
        fixture.state.close().await.unwrap();
        read_fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn midstream_retained_failure_restores_disk_and_live_occupancy() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let object = seed_payload(&remote.bucket, b"retained-source-bytes");
        remote.bucket.fail_range_of(&object);
        let mut staging = ordinary_agreement::staging(
            OperationId::new(),
            object.key.upload_id(),
            VersionId::new(),
        );
        staging.object = Some(object.clone());
        assert!(stage_retained(&ctx, &object, &mut staging).await.is_err());
        assert!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .iter()
                .all(|snapshot| snapshot.status == hfdrive_state::SnapshotStatus::Released)
        );
        assert!(
            std::fs::read_dir(fixture.directory.path())
                .unwrap()
                .filter_map(Result::ok)
                .all(|entry| entry.path().extension().and_then(|ext| ext.to_str()) != Some("snap"))
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            0
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn retained_ready_snapshot_releases_when_peer_wins_staging_cas() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let path = path("a.txt");
        let object = seed_payload(&remote.bucket, b"data");
        let version_a = VersionId::new();
        let item = ItemId::new();
        let mut base =
            ordinary_agreement::staging(OperationId::new(), object.key.upload_id(), version_a);
        base.object = Some(object.clone());
        base.item_id = Some(*item.as_uuid());
        let work_a = ordinary_agreement::record_pending(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding(&fixture_a),
            &path,
            None,
            item,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    object.key.upload_id(),
                )),
                destination: None,
            },
            None,
            Some(base),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let previous = work_a.staging.clone().unwrap();
        let mut staged = previous.clone();
        let snapshot = stage_retained(&ctx_a, &object, &mut staged).await.unwrap();
        assert!(snapshot.path.exists());

        let decided_b = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            &cancel,
        )
        .await
        .unwrap();
        let work_b = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            decided_b.as_ref(),
            item,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"peer"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            Some(ordinary_agreement::staging(
                OperationId::new(),
                UploadId::new(),
                VersionId::new(),
            )),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_operation = work_b.record.pending.as_ref().unwrap().operation_id;
        // Re-mirroring B's newer shared record makes A's old work revision
        // stale before its Ready retained source can be attached.
        ordinary_agreement::load(
            &fixture_a.account,
            &remote,
            fixture_a.connection,
            &binding(&fixture_a),
            &path,
            &cancel,
        )
        .await
        .unwrap();
        assert!(
            persist_write_staging(&ctx_a, &path, &work_a, &previous, &staged)
                .await
                .is_err()
        );
        assert!(!snapshot.path.exists());
        assert!(
            fixture_a
                .account
                .list_snapshots(fixture_a.connection)
                .await
                .unwrap()
                .iter()
                .all(|snapshot| snapshot.status == hfdrive_state::SnapshotStatus::Released)
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture_a.account)
                .await
                .unwrap(),
            0
        );
        let shared = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path,
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            shared.record.pending.unwrap().operation_id,
            peer_operation,
            "the peer's winning recovery record remains intact"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn delete_and_rename_cleanup_defer_to_peer_publish_before_put() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);

        for rename in [false, true] {
            let key = if rename { "rename.txt" } else { "delete.txt" };
            let old_path = path(key);
            remote.bucket.put(key, b"old!");
            let item = ItemId::new();
            let old_version = VersionId::new();
            let old_operation = OperationId::new();
            let old_record = file_record(item, root_item, key, old_version, old_operation);
            let old_state = file_state(&old_record, Sha256Digest::of(b"old!"), 4);
            let peer_object = seed_payload(&remote.bucket, b"peer");
            let peer_version = VersionId::new();
            let peer_catalog_operation = OperationId::new();
            let mut peer_staging = ordinary_agreement::staging(
                OperationId::new(),
                peer_object.key.upload_id(),
                peer_version,
            );
            peer_staging.object = Some(peer_object.clone());
            peer_staging.item_id = Some(*item.as_uuid());
            peer_staging.catalog_operation = Some(*peer_catalog_operation.as_uuid());
            let peer = ordinary_agreement::record_pending(
                &fixture_b.account,
                &remote,
                fixture_b.connection,
                &binding(&fixture_b),
                &old_path,
                None,
                item,
                TransitionKind::Publish,
                DesiredState::Content {
                    size: 4,
                    sha256: Sha256Digest::of(b"peer"),
                },
                TransitionEvidence {
                    candidate: Some(ordinary_agreement::candidate(
                        4,
                        Sha256Digest::of(b"peer"),
                        peer_object.key.upload_id(),
                    )),
                    destination: Some(DestinationEvidence {
                        size: 4,
                        sha256: Sha256Digest::of(b"old!"),
                        validator: remote.bucket.etag(key),
                    }),
                },
                None,
                Some(peer_staging),
                None,
                &cancel,
            )
            .await
            .unwrap();
            let peer_bytes = hfdrive_core::path_agreement::to_bytes(&peer.record).unwrap();

            let mut final_by_item = BTreeMap::new();
            if rename {
                final_by_item.insert(item, (path("renamed.txt"), old_state.clone()));
            }
            let mut publication = OrdinaryPublication::default();
            let result = cleanup_path(
                &ctx_a,
                &old_path,
                &old_state,
                &final_by_item,
                &mut publication,
            )
            .await;
            assert!(matches!(result, Err(OrdinaryError::Stale)));
            let shared = remote
                .read_sync_record(&old_path, &cancel)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(shared.bytes.as_ref(), peer_bytes.as_slice());
            assert_eq!(remote.bucket.bytes_of(key).unwrap(), b"old!");
            assert_eq!(publication.manual, 0);
        }
        assert!(remote.bucket.writes().is_empty());
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn publish_and_restore_pre_cas_journal_recovers_original_replace() {
        for kind in [TransitionKind::Publish, TransitionKind::Restore] {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
            let old_item = state_at(&committed, fixture.root_item, "a.txt");
            let old_validator = remote.bucket.etag("a.txt");
            let object = seed_payload(&remote.bucket, b"new!");
            let version = VersionId::new();
            let operation = OperationId::new();
            let plan = plan_for(
                fixture.workspace,
                vec![RemoteOp {
                    record: file_record(
                        old_item.item_id,
                        fixture.root_item,
                        "a.txt",
                        version,
                        operation,
                    ),
                    change: ChangeKind::Content,
                    old_revision: Some(old_item.item_revision),
                }],
                vec![planned_version(version, object.clone(), "a.txt")],
            );
            let decided = ordinary_agreement::load(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                &path("a.txt"),
                ctx.cancel,
            )
            .await
            .unwrap();
            remote.bucket.fail_record_write_after_land();
            let interrupted = record_publish_pending(
                &ctx,
                &path("a.txt"),
                decided.as_ref(),
                old_item.item_id,
                version,
                operation,
                Some(plan.versions[0].display.clone()),
                Some("a.txt".to_owned()),
                None,
                4,
                Sha256Digest::of(b"new!"),
                kind,
                Some(DestinationEvidence {
                    size: 4,
                    sha256: Sha256Digest::of(b"old!"),
                    validator: old_validator.clone(),
                }),
                None,
                Some(&object),
            )
            .await;
            assert!(matches!(
                interrupted,
                Err(OrdinaryError::Remote(RemoteError::Transport))
            ));

            let shared = remote
                .read_sync_record(&path("a.txt"), &cancel)
                .await
                .unwrap()
                .unwrap();
            let shared = hfdrive_core::path_agreement::from_bytes(&shared.bytes).unwrap();
            let pending = shared.pending.as_ref().unwrap();
            assert_eq!(pending.kind, kind);
            let intent = pending.intent.as_ref().unwrap();
            assert_eq!(intent.item_id, old_item.item_id);
            assert_eq!(intent.version_id, version);
            assert_eq!(intent.catalog_operation, operation);
            let local_row = fixture
                .account
                .path_agreement(fixture.connection, path("a.txt"))
                .await
                .unwrap()
                .unwrap();
            let local = ordinary_agreement::decode_work(&local_row).unwrap();
            assert!(local.record.pending.is_none());
            let journaled = local.staging.as_ref().unwrap();
            assert_eq!(journaled.operation_id, *pending.operation_id.as_uuid());
            assert_eq!(journaled.item_id, Some(*old_item.item_id.as_uuid()));
            assert_eq!(journaled.version_id, *version.as_uuid());
            assert_eq!(journaled.catalog_operation, Some(*operation.as_uuid()));
            assert_eq!(
                journaled.object.as_ref().unwrap().key.upload_id(),
                object.key.upload_id()
            );

            let mut captured = BTreeMap::new();
            captured.insert(
                object.key.upload_id(),
                staged_source(&fixture, object.key.upload_id(), b"new!"),
            );
            let restore_items = if kind == TransitionKind::Restore {
                BTreeSet::from([old_item.item_id])
            } else {
                Default::default()
            };
            let publication = publish_ordinary(
                &ctx,
                &committed,
                &plan.remote_ops,
                &plan.versions,
                &OrdinaryOverlay::default(),
                &restore_items,
                &captured,
            )
            .await
            .unwrap();
            assert_eq!(publication.written, 1);
            assert_eq!(
                remote.bucket.writes().last().unwrap(),
                &format!("ordinary a.txt replace:{old_validator}"),
                "recovery uses the original replacement guard"
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn pre_cas_adoption_reuses_snapshot_with_one_file_budget() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let path = path("a.txt");
        remote.bucket.put("a.txt", b"data");

        // Stop after the operation-bound local journal but before its shared
        // CAS. The ready snapshot already occupies the entire byte budget.
        let operation = OperationId::new();
        let upload = UploadId::new();
        let version = VersionId::new();
        let item = ItemId::new();
        let mut staging = ordinary_agreement::staging(operation, upload, version);
        let snapshot = stage_download(&ctx, &path, &mut staging).await.unwrap();
        staging.item_id = Some(*item.as_uuid());
        staging.display_time = Some("2026-12-03T00:00:00Z".to_owned());
        staging.display_name = Some("a.txt".to_owned());
        let observed = ctx
            .remote
            .observe_ordinary(&path, ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        staging.validator = Some(observed.validator.clone());
        let pending = PendingTransition {
            operation_id: operation,
            kind: TransitionKind::Adopt,
            desired: DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            evidence: TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload,
                )),
                destination: Some(ordinary_agreement::destination(
                    &observed,
                    Sha256Digest::of(b"data"),
                )),
            },
            intent: Some(hfdrive_core::path_agreement::TransitionIntent {
                item_id: item,
                version_id: version,
                catalog_operation: operation,
            }),
            manual_action: None,
        };
        let record = ordinary_agreement::next_record(
            None,
            &path,
            &binding(&fixture),
            AgreedState::Deleted(AgreedDeletion {
                item_id: item,
                revision: operation,
            }),
            Some(pending),
        )
        .unwrap();
        ordinary_agreement::journal_transition(
            &fixture.account,
            fixture.connection,
            &path,
            None,
            &record,
            &staging,
        )
        .await
        .unwrap();
        assert!(
            remote
                .read_sync_record(&path, &cancel)
                .await
                .unwrap()
                .is_none(),
            "the interruption precedes the shared CAS"
        );

        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(overlay.drift, 0);
        assert_eq!(overlay.versions.len(), 1);
        assert_eq!(overlay.versions[0].version_id, version);
        assert_eq!(overlay.versions[0].object.key.upload_id(), upload);
        assert_eq!(
            overlay.adopted.get(&path),
            Some(&(4, Sha256Digest::of(b"data")))
        );
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].snapshot_id, snapshot.snapshot_id);
        assert_eq!(
            remote.bucket.opens.lock().unwrap().get("a.txt").copied(),
            Some(2),
            "the restart performs only its digest-proving GET, not a second download"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_delete_revalidates_source_digest_without_writes() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed_a = adopt(&fixture_a, &ctx_a, &remote, &root_a, "a.txt", b"data").await;
        let item = state_at(&committed_a, root_item, "a.txt");
        // The initial visible instruction must be backed by the same native
        // content-bound source proof required in production. Without this
        // immutable version record the correct projection is suppressed.
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(
            &remote.bucket,
            workspace,
            item.content_version_id.unwrap(),
            &object,
            "a.txt",
        );
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: operation,
                    deletion_operation: Some(operation),
                    ..item.to_record()
                },
                change: ChangeKind::Deletion,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        assert_eq!(
            publish_ordinary(
                &ctx_a,
                &committed_a,
                &plan.remote_ops,
                &plan.versions,
                &OrdinaryOverlay::default(),
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap()
            .manual,
            1
        );
        let committed_deleted = apply_ops(&committed_a, &plan.remote_ops, &plan.versions).unwrap();
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        collect_ordinary(&read_only, &committed_deleted)
            .await
            .unwrap();
        assert_eq!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .len(),
            1
        );

        // A normal bucket client replaces the target with different bytes of
        // the same size while the writer is offline. The read-only device must
        // stop telling the user to delete this replacement.
        remote.bucket.put("a.txt", b"evil");
        let old_path = path("a.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let writes_before = remote.bucket.writes().len();
        let overlay = collect_ordinary(&read_only, &committed_deleted)
            .await
            .unwrap();
        assert!(overlay.drift >= 1);
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none()
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let shared_after = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_after);
        assert_eq!(remote.bucket.writes().len(), writes_before);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_scan_settles_pending_path_after_it_leaves_both_trees() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root_a = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed_a = adopt(&fixture_a, &ctx_a, &remote, &root_a, "a.txt", b"data").await;
        let item = state_at(&committed_a, root_item, "a.txt");
        let version = item.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(&remote.bucket, workspace, version, &object, "a.txt");
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        publish_ordinary(
            &ctx_a,
            &committed_a,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed_renamed = apply_ops(&committed_a, &plan.remote_ops, &plan.versions).unwrap();
        let old_path = path("a.txt");
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        collect_ordinary(&read_only, &committed_renamed)
            .await
            .unwrap();
        assert_eq!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .len(),
            1
        );

        // The user removes the old name and the writable peer settles it. The
        // old path is now in neither tree, but B's pending mirror must still
        // be revisited so its instruction and pending count clear as well.
        remote.bucket.direct_delete("a.txt");
        collect_ordinary(&ctx_a, &committed_renamed).await.unwrap();
        assert!(
            agreement(&fixture_a, &old_path)
                .await
                .unwrap()
                .pending
                .is_none()
        );
        let writes_before = remote.bucket.writes().len();
        let overlay = collect_ordinary(&read_only, &committed_renamed)
            .await
            .unwrap();
        assert_eq!(overlay.drift, 0);
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .is_none()
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(remote.bucket.writes().len(), writes_before);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_staging_admission_preserves_cancellation() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"data");
        cancel.cancel();
        let error = collect_ordinary(&ctx, &root).await.unwrap_err();
        assert!(matches!(
            error,
            OrdinaryError::Remote(RemoteError::Cancelled)
        ));
        assert!(
            fixture
                .account
                .list_snapshots(fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_put_preserves_cancellation_without_user_write() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let object = seed_payload(&remote.bucket, b"data");
        let version = VersionId::new();
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(
                    ItemId::new(),
                    fixture.root_item,
                    "a.txt",
                    version,
                    operation,
                ),
                change: ChangeKind::Create,
                old_revision: None,
            }],
            vec![planned_version(version, object.clone(), "a.txt")],
        );
        let mut captured = BTreeMap::new();
        captured.insert(
            object.key.upload_id(),
            staged_source(&fixture, object.key.upload_id(), b"data"),
        );
        cancel.cancel();
        let error = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &captured,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            OrdinaryError::Remote(RemoteError::Cancelled)
        ));
        assert!(remote.bucket.writes().is_empty());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn peer_blocked_cleanup_blocks_head_until_matching_obligation() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let old_path = path("a.txt");
        remote.bucket.put("a.txt", b"old!");
        let item = ItemId::new();
        let version = VersionId::new();
        let old_record = file_record(item, root_item, "a.txt", version, OperationId::new());
        let old_state = file_state(&old_record, Sha256Digest::of(b"old!"), 4);
        let committed = view(vec![root_state(root_item), old_state.clone()]);

        // B has installed its publication agreement but is paused before its
        // ordinary PUT. A must preserve that recovery record and must not let
        // HEAD commit the deletion without a durable cleanup obligation.
        let peer_object = seed_payload(&remote.bucket, b"peer");
        let peer_version = VersionId::new();
        let mut peer_staging = ordinary_agreement::staging(
            OperationId::new(),
            peer_object.key.upload_id(),
            peer_version,
        );
        peer_staging.object = Some(peer_object.clone());
        let peer = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &old_path,
            None,
            item,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"peer"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"peer"),
                    peer_object.key.upload_id(),
                )),
                destination: Some(DestinationEvidence {
                    size: 4,
                    sha256: Sha256Digest::of(b"old!"),
                    validator: remote.bucket.etag("a.txt"),
                }),
            },
            None,
            Some(peer_staging),
            None,
            &cancel,
        )
        .await
        .unwrap();
        let peer_bytes = hfdrive_core::path_agreement::to_bytes(&peer.record).unwrap();
        let deletion = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: deletion,
                    deletion_operation: Some(deletion),
                    ..old_record
                },
                change: ChangeKind::Deletion,
                old_revision: Some(old_state.item_revision),
            }],
            vec![],
        );
        let blocked = publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(blocked.cleanup_unlanded, 1);
        assert_eq!(blocked.manual, 0);
        let shared = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.bytes.as_ref(), peer_bytes.as_slice());
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"old!");

        // Once the exact cleanup is installed (by either device), the same
        // round recognizes its durable obligation instead of returning Stale
        // or issuing another CAS. HEAD may now proceed with cleanup pending.
        let cleanup = ordinary_agreement::record_pending(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &old_path,
            Some(&peer),
            item,
            TransitionKind::Delete,
            DesiredState::Deleted,
            TransitionEvidence {
                candidate: None,
                destination: Some(DestinationEvidence {
                    size: 4,
                    sha256: Sha256Digest::of(b"old!"),
                    validator: remote.bucket.etag("a.txt"),
                }),
            },
            Some(MANUAL_DELETE_PATH.to_owned()),
            None,
            None,
            &cancel,
        )
        .await
        .unwrap();
        let cleanup_bytes = hfdrive_core::path_agreement::to_bytes(&cleanup.record).unwrap();
        let ready = publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(ready.cleanup_unlanded, 0);
        assert_eq!(ready.manual, 1);
        let shared = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.bytes.as_ref(), cleanup_bytes.as_slice());
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn absent_rename_source_settles_before_same_size_recreation() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "old.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "old.txt");
        let operation = OperationId::new();
        let object = seed_payload(&remote.bucket, b"old!");
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "new.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        // The user removes the source after planning but before cleanup can
        // install its transition. The destination still publishes safely.
        remote.bucket.direct_delete("old.txt");
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let moved = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        // An unrelated historical tombstone still occupies the old path in
        // the catalog iteration. It must not hide the committed move proof.
        let historical_operation = OperationId::new();
        let historical = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(fixture.root_item),
            name: "old.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: historical_operation,
            content_version_id: Some(VersionId::new()),
            deleted: true,
            content_operation: historical_operation,
            location_operation: historical_operation,
            deletion_operation: Some(historical_operation),
        };
        let mut items: Vec<_> = moved.iter().cloned().collect();
        items.push(file_state(&historical, Sha256Digest::of(b"gone"), 4));
        let moved = view(items);

        // Different bytes of the same length recreate the old name
        // immediately after HEAD, before any intervening absent scan. The
        // committed move itself settles the historical agreement; it cannot
        // reject the recreation as a stale binding or reuse the moved item.
        remote.bucket.put("old.txt", b"new!");
        let overlay = collect_ordinary(&ctx, &moved).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("old.txt")),
            Some(&(4, Sha256Digest::of(b"new!")))
        );
        let merged = apply_ops(&moved, &overlay.ops, &overlay.versions).unwrap();
        let old_state = state_at(&merged, fixture.root_item, "old.txt");
        let new_state = state_at(&merged, fixture.root_item, "new.txt");
        assert_ne!(old_state.item_id, new_state.item_id);
        assert_eq!(old_state.content_sha256, Some(Sha256Digest::of(b"new!")));
        assert_eq!(new_state.content_sha256, Some(Sha256Digest::of(b"old!")));
        let settled = collect_ordinary(&ctx, &merged).await.unwrap();
        assert!(settled.replan.is_empty());
        assert!(
            settled.ops.is_empty(),
            "the recreation settles without a stale-binding loop"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn vanished_delete_source_settles_before_same_size_recreation() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: operation,
                    deletion_operation: Some(operation),
                    ..item.to_record()
                },
                change: ChangeKind::Deletion,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        // The source disappears before cleanup installs any transition, then
        // the deletion HEAD commits. A same-size recreation arrives before an
        // intervening absent scan can retire the old Present agreement.
        remote.bucket.delete_on_next_observe("a.txt");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 0);
        let deleted = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        // A different deleted item can shadow the agreed item's tombstone at
        // the same path. Deletion proof must still find the agreed identity.
        let shadow_operation = OperationId::new();
        let shadow = ItemRecord {
            item_id: ItemId::new(),
            parent_id: Some(fixture.root_item),
            name: "a.txt".to_owned(),
            kind: ItemKind::File,
            item_revision: shadow_operation,
            content_version_id: Some(VersionId::new()),
            deleted: true,
            content_operation: shadow_operation,
            location_operation: shadow_operation,
            deletion_operation: Some(shadow_operation),
        };
        let shadow = file_state(&shadow, Sha256Digest::of(b"gone"), 4);
        let mut items: Vec<_> = deleted.iter().cloned().collect();
        items.push(shadow.clone());
        let deleted = view(items);
        let mut shadowed = Occupancy::from_view(&deleted, fixture.root_item).unwrap();
        shadowed.insert(path("a.txt"), shadow);
        let work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            historical_agreement_deletion(
                &path("a.txt"),
                &work,
                shadowed.get(&path("a.txt")),
                &shadowed,
            )
            .is_some(),
            "a shadowing tombstone cannot hide the agreed item's deletion"
        );
        remote.bucket.put("a.txt", b"new!");

        let overlay = collect_ordinary(&ctx, &deleted).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")),
            Some(&(4, Sha256Digest::of(b"new!")))
        );
        let recreated = apply_ops(&deleted, &overlay.ops, &overlay.versions).unwrap();
        let settled = collect_ordinary(&ctx, &recreated).await.unwrap();
        assert!(settled.replan.is_empty());
        assert!(settled.ops.is_empty());
        assert_eq!(
            state_at(&recreated, fixture.root_item, "a.txt").content_sha256,
            Some(Sha256Digest::of(b"new!"))
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn new_cleanup_on_settled_mirror_starts_locally_suppressed() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let root = view(vec![root_state(root_item)]);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "a.txt", b"data").await;
        let item = state_at(&committed, root_item, "a.txt");
        // B already mirrors the settled revision, then a new cleanup operation
        // appears on that same row. Load is the interruption boundary: no
        // object verification has run yet, so no instruction may be visible.
        ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path("a.txt"),
            &cancel,
        )
        .await
        .unwrap();
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: operation,
                    deletion_operation: Some(operation),
                    ..item.to_record()
                },
                change: ChangeKind::Deletion,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let loaded = ordinary_agreement::load(
            &fixture_b.account,
            &remote,
            fixture_b.connection,
            &binding(&fixture_b),
            &path("a.txt"),
            &cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            loaded
                .record
                .pending
                .as_ref()
                .unwrap()
                .manual_action
                .as_deref(),
            Some(MANUAL_DELETE_PATH),
            "the shared evidence remains intact"
        );
        assert!(
            agreement(&fixture_b, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none()
        );
        assert!(
            fixture_b
                .account
                .list_pending_manual_path_agreements(fixture_b.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn writable_cleanup_withdraws_before_refused_same_size_import() {
        for rename in [false, true] {
            let workspace = hfdrive_core::ids::WorkspaceId::new();
            let root_item = ItemId::new();
            let fixture_a = device_fixture(workspace, root_item).await;
            let fixture_b = device_fixture(workspace, root_item).await;
            let remote = EngineRemote::default();
            let writer_scheduler = Scheduler::new(Default::default());
            let peer_scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: 1,
                minimum_free_bytes: 0,
                ..Default::default()
            });
            let cancel = CancellationToken::new();
            let ctx_a = context(&fixture_a, &remote, &writer_scheduler, &cancel, true);
            let ctx_b = context(&fixture_b, &remote, &peer_scheduler, &cancel, true);
            let root = view(vec![root_state(root_item)]);
            let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "old.txt", b"old!").await;
            let item = state_at(&committed, root_item, "old.txt");
            let operation = OperationId::new();
            let (record, change, versions) = if rename {
                let object = seed_payload(&remote.bucket, b"old!");
                (
                    ItemRecord {
                        name: "new.txt".to_owned(),
                        item_revision: operation,
                        location_operation: operation,
                        ..item.to_record()
                    },
                    ChangeKind::Location,
                    vec![planned_version(
                        item.content_version_id.unwrap(),
                        object,
                        "new.txt",
                    )],
                )
            } else {
                (
                    ItemRecord {
                        deleted: true,
                        item_revision: operation,
                        deletion_operation: Some(operation),
                        ..item.to_record()
                    },
                    ChangeKind::Deletion,
                    vec![],
                )
            };
            let plan = plan_for(
                workspace,
                vec![RemoteOp {
                    record,
                    change,
                    old_revision: Some(item.item_revision),
                }],
                versions,
            );
            publish_ordinary(
                &ctx_a,
                &committed,
                &plan.remote_ops,
                &plan.versions,
                &OrdinaryOverlay::default(),
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
            let committed_after = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();

            // A fresh writable peer exposes either cleanup kind only after
            // its source (and rename destination) proof has completed.
            collect_ordinary(&ctx_b, &committed_after).await.unwrap();
            assert!(
                agreement(&fixture_b, &path("old.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_some()
            );
            remote.bucket.put("old.txt", b"evil");
            let overlay = collect_ordinary(&ctx_b, &committed_after).await.unwrap();
            assert!(overlay.drift >= 1);
            assert!(!overlay.adopted.contains_key(&path("old.txt")));
            assert!(
                agreement(&fixture_b, &path("old.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_none(),
                "admission refusal cannot leave the replacement deleteable"
            );
            let shared = remote
                .read_sync_record(&path("old.txt"), &cancel)
                .await
                .unwrap()
                .unwrap();
            let shared = hfdrive_core::path_agreement::from_bytes(&shared.bytes).unwrap();
            assert!(shared.pending.unwrap().manual_action.is_none());
            assert_eq!(remote.bucket.bytes_of("old.txt").unwrap(), b"evil");
            fixture_a.state.close().await.unwrap();
            fixture_b.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn visible_cleanup_is_suppressed_when_a_later_inventory_page_fails() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"data").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let object = seed_payload(&remote.bucket, b"data");
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "b.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some(),
            "the regression starts with an already-visible instruction"
        );

        // Page one contains only managed keys. The source is omitted and the
        // later-page transport fails, so cleanup reproof cannot even start.
        remote.bucket.put(".hfdrive/HEAD", b"managed");
        remote
            .bucket
            .put(".hfdrive/sync/entries/0000.json", b"managed");
        remote.bucket.hide("a.txt");
        remote.bucket.fail_listing_after_first_page();
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(!overlay.complete_inventory);
        assert!(overlay.drift >= 1);
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "an incomplete reproof withdraws the visible local instruction"
        );
        let shared = remote
            .read_sync_record(&path("a.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();
        let shared = hfdrive_core::path_agreement::from_bytes(&shared.bytes).unwrap();
        assert!(
            shared.pending.unwrap().manual_action.is_some(),
            "local suppression does not rewrite the shared recovery record"
        );

        remote
            .bucket
            .fail_list_followup
            .store(false, Ordering::SeqCst);
        remote.bucket.hidden.lock().unwrap().remove("a.txt");
        collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some(),
            "complete positive source and destination proof restores it"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn read_only_unlisted_live_cleanup_is_suppressed_not_settled() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let root = view(vec![root_state(root_item)]);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "a.txt", b"data").await;
        let item = state_at(&committed, root_item, "a.txt");
        let object = seed_payload(&remote.bucket, b"data");
        seed_version(
            &remote.bucket,
            workspace,
            item.content_version_id.unwrap(),
            &object,
            "a.txt",
        );
        let operation = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: operation,
                    deletion_operation: Some(operation),
                    ..item.to_record()
                },
                change: ChangeKind::Deletion,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        // The writer stops after recording cleanup but before HEAD. Its
        // committed catalog therefore still carries the live source.
        publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(
            agreement(&fixture_b, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some()
        );

        remote.bucket.direct_delete("a.txt");
        let writes_before = remote.bucket.writes().len();
        let shared_before = remote
            .read_sync_record(&path("a.txt"), &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(overlay.drift >= 1);
        let local = agreement(&fixture_b, &path("a.txt")).await.unwrap();
        assert!(local.pending.as_ref().unwrap().manual_action.is_none());
        assert!(!matches!(local.agreed, AgreedState::Deleted(_)));
        let shared_after = remote
            .read_sync_record(&path("a.txt"), &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(shared_before, shared_after);
        assert_eq!(remote.bucket.writes().len(), writes_before);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// Finding 12 regression (Delete, complete-listing absence): the writer
    /// committed the tombstone and stopped before agreement settlement, so the
    /// shared record still carries its pending Delete. A read-only device
    /// settles the removal in its own mirror — zero remote writes, zero drift
    /// and zero pending work — and the settlement survives later rounds and
    /// reloads although the shared record still carries the old pending.
    #[tokio::test]
    async fn read_only_settles_committed_delete_tombstone_without_remote_writes() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "gone.txt", b"bye!").await;

        // The Hub-side removal reconciles to its tombstone; the writer stops
        // immediately after the tombstone commit, before any settlement.
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx_a, &committed).await.unwrap();
        assert!(tomb.ops.iter().any(|op| op.record.deleted));
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let old_path = path("gone.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert!(
            hfdrive_core::path_agreement::from_bytes(&shared_before)
                .unwrap()
                .pending
                .as_ref()
                .is_some_and(|pending| pending.kind == TransitionKind::Delete),
            "the writer stopped before agreement settlement"
        );

        // The complete listing walks every key without listing the exact key:
        // its absence is proved, and the committed tombstone of that exact
        // item is the deletion proof.
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let writes_before = remote.bucket.writes().len();
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(overlay.complete_inventory);
        assert_eq!(overlay.drift, 0, "the settled removal never drifts");
        assert!(
            overlay.ops.is_empty(),
            "read-only rounds never plan remote mutations"
        );
        assert_eq!(
            remote.bucket.writes().len(),
            writes_before,
            "zero remote writes"
        );
        assert_eq!(
            remote
                .read_sync_record(&old_path, &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            shared_before,
            "the shared record is never rewritten"
        );

        // The local agreement settled and its pending work is gone.
        let local = agreement(&fixture_b, &old_path).await.unwrap();
        assert!(
            local.pending.is_none(),
            "the pending removal settles locally"
        );
        assert!(matches!(local.agreed, AgreedState::Deleted(_)));
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            0,
            "no pending work remains"
        );

        // Stable convergence: the next round and the next load keep the
        // settlement although the shared record still carries the old pending.
        let again = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(again.drift, 0, "convergence is stable on the next round");
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(loaded.record.pending.is_none());
        assert!(matches!(loaded.record.agreed, AgreedState::Deleted(_)));
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            0
        );
        assert_eq!(remote.bucket.writes().len(), writes_before);

        // A writable peer settling the very same removal installs exactly the
        // record the local settlement already holds: the mirror refreshes its
        // validator without any error and stays settled and counted.
        let settle = collect_ordinary(&ctx_a, &committed).await.unwrap();
        assert!(settle.ops.is_empty());
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(loaded.record.pending.is_none());
        assert!(matches!(loaded.record.agreed, AgreedState::Deleted(_)));
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            0
        );
        let again = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(again.drift, 0);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// Finding 12 regression (RenameCleanup, incomplete-listing/direct-
    /// observation absence): a gap in the incomplete listing never settles the
    /// removal, but once one direct native observation of the exact old name
    /// finds it gone — with the exact identity live at its committed move
    /// destination — the read-only device settles the cleanup in its own
    /// mirror with zero remote writes, stably across rounds and reloads.
    #[tokio::test]
    async fn read_only_settles_rename_cleanup_after_direct_observation_only() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "docs/old.txt", b"old!").await;
        let docs_id = state_at(&committed, root_item, "docs").item_id;
        let item = state_at(&committed, root_item, "docs/old.txt");
        let version = item.content_version_id.unwrap();
        let object = seed_payload(&remote.bucket, b"old!");
        seed_version(&remote.bucket, workspace, version, &object, "docs/old.txt");

        // The rename publishes the safe new name and records the old name's
        // cleanup; the writer stops immediately after the move commit.
        let op = OperationId::new();
        let plan = plan_for(
            workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    item_id: item.item_id,
                    parent_id: Some(docs_id),
                    name: "new.txt".to_owned(),
                    kind: ItemKind::File,
                    item_revision: op,
                    content_version_id: Some(version),
                    deleted: false,
                    content_operation: item.content_operation,
                    location_operation: op,
                    deletion_operation: None,
                },
                change: ChangeKind::Location,
                old_revision: None,
            }],
            vec![planned_version(version, object, "new.txt")],
        );
        publish_ordinary(
            &ctx_a,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        // The move committed. The destination's publication settles against
        // that committed catalog, while the old name's cleanup cannot settle
        // while its bytes still hold the source: the shared record keeps the
        // pending RenameCleanup exactly as a writer stopped before settlement
        // leaves it.
        let settle = collect_ordinary(&ctx_a, &committed).await.unwrap();
        assert!(
            settle.ops.is_empty(),
            "the move commit plans nothing further"
        );
        let old_path = path("docs/old.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert!(
            hfdrive_core::path_agreement::from_bytes(&shared_before)
                .unwrap()
                .pending
                .as_ref()
                .is_some_and(|pending| pending.kind == TransitionKind::RenameCleanup),
            "the writer stopped before agreement settlement"
        );

        // The read-only device observes the old name while it is still
        // listed: its mirror learns the pending removal.
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let writes_before = remote.bucket.writes().len();
        let learning = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(learning.drift >= 1, "the pending removal is not current");
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .is_some()
        );

        // The old name is hidden from the listing and the walk fails after its
        // first page: the gap proves nothing and never settles the removal.
        // The seeded directory entries only pad the walk past page one.
        remote.bucket.hide("docs/old.txt");
        remote.bucket.seed_directory("filler-a/");
        remote.bucket.seed_directory("filler-b/");
        remote.bucket.fail_listing_after_first_page();
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(!overlay.complete_inventory);
        assert!(overlay.drift >= 1, "a listing gap never settles a removal");
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .is_some(),
            "the removal stays pending behind the gap"
        );
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            1
        );

        // The user removes the old name. The listing stays incomplete, so
        // only one direct native observation proves the exact key absent; the
        // exact identity is live at its committed move destination.
        remote.bucket.direct_delete("docs/old.txt");
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(!overlay.complete_inventory);
        assert_eq!(overlay.drift, 0, "the directly proved removal settles");
        assert!(overlay.ops.is_empty());
        assert_eq!(
            remote.bucket.writes().len(),
            writes_before,
            "zero remote writes"
        );
        assert_eq!(
            remote
                .read_sync_record(&old_path, &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            shared_before,
            "the shared record is never rewritten"
        );

        // The local cleanup agreement settled and its pending work is gone.
        let local = agreement(&fixture_b, &old_path).await.unwrap();
        assert!(local.pending.is_none(), "the cleanup settles locally");
        assert!(matches!(local.agreed, AgreedState::Deleted(_)));
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            0,
            "no pending work remains"
        );

        // Stable convergence on a subsequent round and reload.
        let again = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(again.drift, 0, "convergence is stable on the next round");
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(loaded.record.pending.is_none());
        assert!(matches!(loaded.record.agreed, AgreedState::Deleted(_)));
        assert_eq!(remote.bucket.writes().len(), writes_before);

        // Settlement must not make this old name invisible to later shared
        // work. The peer installs a same-revision content transition after
        // the local settlement; the next read-only round must reload it and
        // fail closed rather than skipping the settled row and claiming
        // readiness. The peer's record remains untouched.
        let decided = ordinary_agreement::load(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        ordinary_agreement::record_pending(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            decided.as_ref(),
            item.item_id,
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"old!"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            None,
            None,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        let writes_after_peer = remote.bucket.writes().len();
        let error = collect_ordinary(&read_only, &committed).await.unwrap_err();
        assert!(matches!(error, OrdinaryError::Format), "{error:?}");
        assert_eq!(remote.bucket.writes().len(), writes_after_peer);
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// The removal proof never suppresses a content transition: a pending
    /// Adopt (like Publish and Restore) at the path stays pending and
    /// unsettled although the exact key is observed absent and the committed
    /// catalog carries that exact item's tombstone.
    #[tokio::test]
    async fn read_only_removal_proof_never_settles_content_pendings() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "x.txt", b"data").await;
        let item = state_at(&committed, root_item, "x.txt");

        // A content transition is recorded before its effects; the writer
        // stops with its adoption in flight.
        let decided = ordinary_agreement::load(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &path("x.txt"),
            ctx_a.cancel,
        )
        .await
        .unwrap();
        ordinary_agreement::record_pending(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &path("x.txt"),
            decided.as_ref(),
            item.item_id,
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            None,
            None,
            ctx_a.cancel,
        )
        .await
        .unwrap();

        // The Hub-side removal commits that exact item's tombstone.
        let operation = OperationId::new();
        let tombstone = RemoteOp {
            record: ItemRecord {
                deleted: true,
                item_revision: operation,
                deletion_operation: Some(operation),
                ..item.to_record()
            },
            change: ChangeKind::Deletion,
            old_revision: Some(item.item_revision),
        };
        let committed = apply_ops(&committed, std::slice::from_ref(&tombstone), &[]).unwrap();
        remote.bucket.direct_delete("x.txt");

        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let writes_before = remote.bucket.writes().len();
        let shared_before = remote
            .read_sync_record(&path("x.txt"), &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(
            overlay.drift >= 1,
            "a content transition is never claimed current"
        );
        assert!(
            agreement(&fixture_b, &path("x.txt"))
                .await
                .unwrap()
                .pending
                .is_some(),
            "the removal proof never suppresses a content transition"
        );
        assert_eq!(remote.bucket.writes().len(), writes_before);
        assert_eq!(
            remote
                .read_sync_record(&path("x.txt"), &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            shared_before,
            "the shared record is never rewritten"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// A local settlement can never hide new shared work: a peer record that
    /// lands at the same revision carrying a pending transition is failed
    /// closed — its transition is never suppressed behind a settled mirror
    /// row that cannot count it — and the mirror follows the shared record
    /// forward again as soon as it advances past the local row.
    #[tokio::test]
    async fn read_only_local_settlement_fails_closed_on_same_revision_peer_pending() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "gone.txt", b"bye!").await;
        let item = state_at(&committed, root_item, "gone.txt");
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx_a, &committed).await.unwrap();
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let old_path = path("gone.txt");
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let settled = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(settled.drift, 0, "the local settlement starts converged");

        // A peer installs a content transition at the exact revision the
        // reader's local settlement occupies.
        let decided = ordinary_agreement::load(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        ordinary_agreement::record_pending(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            decided.as_ref(),
            item.item_id,
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"bye!"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            None,
            None,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        let shared_after_peer = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        let writes_before = remote.bucket.writes().len();

        // The settled mirror row can neither follow the new work nor count
        // it: the disagreement fails closed instead of projecting readiness.
        let error = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, OrdinaryError::Format), "{error:?}");
        let error = collect_ordinary(&read_only, &committed).await.unwrap_err();
        assert!(matches!(error, OrdinaryError::Format), "{error:?}");
        assert_eq!(
            remote.bucket.writes().len(),
            writes_before,
            "zero remote writes"
        );
        assert_eq!(
            remote
                .read_sync_record(&old_path, &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            shared_after_peer,
            "the peer's record is never erased"
        );

        // Recovery: the shared record advances past the local row and the
        // mirror follows its evidence again — the peer's pending transition
        // becomes visible and counted.
        let decided = ordinary_agreement::load(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        ordinary_agreement::record_pending(
            ctx_a.state,
            ctx_a.remote,
            ctx_a.connection,
            &ctx_a.binding,
            &old_path,
            decided.as_ref(),
            item.item_id,
            TransitionKind::Publish,
            DesiredState::Content {
                size: 5,
                sha256: Sha256Digest::of(b"re-do"),
            },
            TransitionEvidence {
                candidate: None,
                destination: None,
            },
            None,
            None,
            None,
            ctx_a.cancel,
        )
        .await
        .unwrap();
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            loaded.record.pending.is_some(),
            "the peer's pending transition is followed, never suppressed"
        );
        assert!(
            agreement(&fixture_b, &old_path)
                .await
                .unwrap()
                .pending
                .is_some()
        );
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            1,
            "the pending work is counted again"
        );
        assert!(
            collect_ordinary(&read_only, &committed)
                .await
                .unwrap()
                .drift
                >= 1,
            "a followed content transition is never claimed current"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// An unbound row-ahead mirror never lends its row's staging to a
    /// different shared record: the returned work carries no staging, so
    /// nothing authorizes or resumes from stale evidence, and the shared
    /// record's pending transition is never suppressed.
    #[tokio::test]
    async fn read_only_unbound_row_ahead_never_resumes_with_stale_staging() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "gone.txt", b"bye!").await;
        let item = state_at(&committed, root_item, "gone.txt");
        let version = item.content_version_id.unwrap();
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx_a, &committed).await.unwrap();
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let old_path = path("gone.txt");
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let settled = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(settled.drift, 0);

        // Durable staging bound to a foreign operation sits on the settled
        // row — the exact evidence that must never be lent to another record.
        let stale = ordinary_agreement::staging(OperationId::new(), UploadId::new(), version);
        let settled_work = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        ordinary_agreement::record_staging(
            read_only.state,
            read_only.connection,
            &old_path,
            &settled_work,
            &stale,
        )
        .await
        .unwrap();

        // The shared record object is rewritten — the same bytes under a
        // fresh strong validator — voiding the settlement's binding.
        let current = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap();
        remote
            .write_sync_record(
                &old_path,
                OrdinaryGuard::Replace(
                    current
                        .validator
                        .expect("the record object always carries its strong validator"),
                ),
                current.bytes,
                &cancel,
            )
            .await
            .unwrap();

        // The shared record is the truth again — its pending transition is
        // followed and never suppressed — but the row's stale staging is
        // never attached to it and can neither authorize nor resume anything.
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            loaded.record.pending.is_some(),
            "the shared pending transition is never suppressed"
        );
        assert!(
            loaded.staging.is_none(),
            "stale staging never authorizes or resumes another record"
        );
        let row = fixture_b
            .account
            .path_agreement(fixture_b.connection, old_path.clone())
            .await
            .unwrap()
            .unwrap();
        assert!(
            ordinary_agreement::decode_work(&row)
                .unwrap()
                .staging
                .is_some(),
            "the durable evidence itself stays in the row"
        );
        // With no staging to resume from and an unproven settle, the path is
        // never claimed current.
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(overlay.ops.is_empty());
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// The production read-only native record path carries no strong
    /// validator at all, so the local settlement must survive validator-less
    /// re-reads on its equally narrow proof — the exact record reconstruction
    /// — and still converge with zero remote writes.
    #[tokio::test]
    async fn read_only_local_settlement_survives_validator_less_record_reads() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "gone.txt", b"bye!").await;
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx_a, &committed).await.unwrap();
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let old_path = path("gone.txt");
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;

        // Record reads answer like the production native bounded record path
        // for read-only connections: the body arrives with no validator.
        remote.bucket.deny_record_validators();
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let writes_before = remote.bucket.writes().len();
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(overlay.drift, 0, "the removal settles without a validator");
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            loaded.etag.is_none(),
            "native record reads carry no validator"
        );
        assert!(loaded.record.pending.is_none());
        assert!(matches!(loaded.record.agreed, AgreedState::Deleted(_)));
        let again = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(
            again.drift, 0,
            "the settlement survives validator-less reloads"
        );
        assert_eq!(
            fixture_b
                .account
                .work_counts(fixture_b.connection)
                .await
                .unwrap()
                .pending_files,
            0
        );
        assert_eq!(
            remote.bucket.writes().len(),
            writes_before,
            "zero remote writes"
        );
        assert_eq!(
            remote
                .read_sync_record(&old_path, &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            shared_before,
            "the shared record is never rewritten"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    /// Mixed validator presence — a transport that starts or stops reporting
    /// one — never re-binds a settlement: the unbound mirror falls back to the
    /// shared evidence, its pending transition is followed and never claimed
    /// current, and the durable settlement itself is never erased.
    #[tokio::test]
    async fn read_only_mixed_validator_presence_falls_back_to_shared_evidence() {
        let workspace = hfdrive_core::ids::WorkspaceId::new();
        let root_item = ItemId::new();
        let fixture_a = device_fixture(workspace, root_item).await;
        let fixture_b = device_fixture(workspace, root_item).await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(root_item)]);
        let ctx_a = context(&fixture_a, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture_a, &ctx_a, &remote, &root, "gone.txt", b"bye!").await;
        remote.bucket.direct_delete("gone.txt");
        let tomb = collect_ordinary(&ctx_a, &committed).await.unwrap();
        let committed = apply_ops(&committed, &tomb.ops, &tomb.versions).unwrap();
        let old_path = path("gone.txt");
        let read_only = context(&fixture_b, &remote, &scheduler, &cancel, false);
        let settled = collect_ordinary(&read_only, &committed).await.unwrap();
        assert_eq!(settled.drift, 0, "the settlement binds a validated record");

        // The transport stops reporting validators: the stored strong
        // validator can no longer be confirmed unchanged.
        remote.bucket.deny_record_validators();
        let writes_before = remote.bucket.writes().len();
        let loaded = ordinary_agreement::load(
            read_only.state,
            read_only.remote,
            read_only.connection,
            &read_only.binding,
            &old_path,
            read_only.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(loaded.etag.is_none());
        assert!(
            loaded.record.pending.is_some(),
            "an unbound mirror follows the shared evidence, its pending never suppressed"
        );
        assert!(
            loaded.staging.is_none(),
            "an unbound mirror lends no evidence to another record"
        );
        // The durable settlement itself is never erased by the fallback.
        let local = agreement(&fixture_b, &old_path).await.unwrap();
        assert!(local.pending.is_none() && matches!(local.agreed, AgreedState::Deleted(_)));
        let overlay = collect_ordinary(&read_only, &committed).await.unwrap();
        assert!(
            overlay.drift >= 1,
            "mixed validator presence never claims the path current"
        );
        assert!(overlay.ops.is_empty());
        assert_eq!(
            remote.bucket.writes().len(),
            writes_before,
            "zero remote writes"
        );
        fixture_a.state.close().await.unwrap();
        fixture_b.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ready_snapshot_without_path_journal_is_reclaimed_on_restart() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let source = path("a.txt");
        remote.bucket.put("a.txt", b"data");
        let mut staging =
            ordinary_agreement::staging(OperationId::new(), UploadId::new(), VersionId::new());
        let orphan = stage_download(&ctx, &source, &mut staging).await.unwrap();
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, orphan.snapshot_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Ready
        );
        assert!(
            fixture
                .account
                .path_agreement(fixture.connection, source.clone())
                .await
                .unwrap()
                .is_none(),
            "the interruption is after Ready but before the path journal"
        );
        drop(staging);

        // The orphan occupies the whole one-file budget. Recovery reclaims
        // only its provably unowned operation-bound row, then finishes the
        // import under a fresh durable owner.
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(overlay.versions.len(), 1);
        assert_eq!(
            overlay.adopted.get(&source),
            Some(&(4, Sha256Digest::of(b"data")))
        );
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(snapshots.len(), 2);
        assert_eq!(
            snapshots
                .iter()
                .find(|snapshot| snapshot.snapshot_id == orphan.snapshot_id)
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(!orphan.path.exists());
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            4
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn listed_size_change_releases_obsolete_take_before_replacement() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let source = path("a.txt");
        remote.bucket.put("a.txt", b"data");
        let upload = UploadId::new();
        let version = VersionId::new();
        let item = ItemId::new();
        let mut staging = ordinary_agreement::staging(OperationId::new(), upload, version);
        let obsolete = stage_download(&ctx, &source, &mut staging).await.unwrap();
        let observed = ctx
            .remote
            .observe_ordinary(&source, ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        staging.validator = Some(observed.validator.clone());
        ordinary_agreement::record_pending(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &source,
            None,
            item,
            TransitionKind::Adopt,
            DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload,
                )),
                destination: Some(ordinary_agreement::destination(
                    &observed,
                    Sha256Digest::of(b"data"),
                )),
            },
            None,
            Some(staging),
            None,
            ctx.cancel,
        )
        .await
        .unwrap();

        remote.bucket.put("a.txt", b"new");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&source),
            Some(&(3, Sha256Digest::of(b"new")))
        );
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, obsolete.snapshot_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(!obsolete.path.exists());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn pre_cas_source_disappearance_releases_take_for_other_files() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let source = path("a.txt");
        remote.bucket.put("a.txt", b"data");
        let operation = OperationId::new();
        let upload = UploadId::new();
        let version = VersionId::new();
        let item = ItemId::new();
        let mut staging = ordinary_agreement::staging(operation, upload, version);
        let obsolete = stage_download(&ctx, &source, &mut staging).await.unwrap();
        staging.item_id = Some(*item.as_uuid());
        staging.display_time = Some("2026-12-03T00:00:00Z".to_owned());
        staging.display_name = Some("a.txt".to_owned());
        let observed = ctx
            .remote
            .observe_ordinary(&source, ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        staging.validator = Some(observed.validator.clone());
        let pending = PendingTransition {
            operation_id: operation,
            kind: TransitionKind::Adopt,
            desired: DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"data"),
            },
            evidence: TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"data"),
                    upload,
                )),
                destination: Some(ordinary_agreement::destination(
                    &observed,
                    Sha256Digest::of(b"data"),
                )),
            },
            intent: Some(hfdrive_core::path_agreement::TransitionIntent {
                item_id: item,
                version_id: version,
                catalog_operation: operation,
            }),
            manual_action: None,
        };
        let record = ordinary_agreement::next_record(
            None,
            &source,
            &binding(&fixture),
            AgreedState::Deleted(AgreedDeletion {
                item_id: item,
                revision: operation,
            }),
            Some(pending),
        )
        .unwrap();
        ordinary_agreement::journal_transition(
            &fixture.account,
            fixture.connection,
            &source,
            None,
            &record,
            &staging,
        )
        .await
        .unwrap();

        // a.txt disappears before its pre-CAS reopen. Its released four bytes
        // leave exactly enough budget for the unrelated live b.txt import.
        remote.bucket.direct_delete("a.txt");
        remote.bucket.put("b.txt", b"byte");
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("b.txt")),
            Some(&(4, Sha256Digest::of(b"byte")))
        );
        assert!(!overlay.adopted.contains_key(&source));
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, obsolete.snapshot_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(!obsolete.path.exists());
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn directory_rename_releases_each_retained_source_before_next_file() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let directory_operation = OperationId::new();
        let directory_id = ItemId::new();
        let old_directory = ItemRecord {
            item_id: directory_id,
            parent_id: Some(fixture.root_item),
            name: "old".to_owned(),
            kind: ItemKind::Directory,
            item_revision: directory_operation,
            content_version_id: None,
            deleted: false,
            content_operation: directory_operation,
            location_operation: directory_operation,
            deletion_operation: None,
        };
        let directory_state = ItemState::from_record(&old_directory, None, None).unwrap();
        let a_version = VersionId::new();
        let b_version = VersionId::new();
        let a_record = file_record(
            ItemId::new(),
            directory_id,
            "a.txt",
            a_version,
            OperationId::new(),
        );
        let b_record = file_record(
            ItemId::new(),
            directory_id,
            "b.txt",
            b_version,
            OperationId::new(),
        );
        let a_state = file_state(&a_record, Sha256Digest::of(b"one!"), 4);
        let b_state = file_state(&b_record, Sha256Digest::of(b"two!"), 4);
        let committed = view(vec![
            root_state(fixture.root_item),
            directory_state,
            a_state,
            b_state,
        ]);
        remote.bucket.put("old/a.txt", b"one!");
        remote.bucket.put("old/b.txt", b"two!");
        let a_object = seed_payload(&remote.bucket, b"one!");
        let b_object = seed_payload(&remote.bucket, b"two!");
        seed_version(
            &remote.bucket,
            fixture.workspace,
            a_version,
            &a_object,
            "a.txt",
        );
        seed_version(
            &remote.bucket,
            fixture.workspace,
            b_version,
            &b_object,
            "b.txt",
        );
        let move_operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "new".to_owned(),
                    item_revision: move_operation,
                    location_operation: move_operation,
                    ..old_directory
                },
                change: ChangeKind::Location,
                old_revision: Some(directory_operation),
            }],
            vec![],
        );

        // No direct captures are available. Each child must materialize its
        // retained object, publish, and release that copy before the next
        // child can fit in the same one-file staging budget.
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 2);
        assert_eq!(publication.unlanded, 0);
        assert_eq!(publication.cleanup_unlanded, 0);
        assert_eq!(publication.manual, 2);
        assert_eq!(remote.bucket.bytes_of("new/a.txt").unwrap(), b"one!");
        assert_eq!(remote.bucket.bytes_of("new/b.txt").unwrap(), b"two!");
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(snapshots.len(), 2);
        assert!(
            snapshots
                .iter()
                .all(|snapshot| snapshot.status == hfdrive_state::SnapshotStatus::Released)
        );
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            0
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn historical_cleanup_freezes_destination_before_collection_overlay() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "old.txt", b"old A").await;
        let item = state_at(&committed, fixture.root_item, "old.txt");
        let operation = OperationId::new();
        let object = seed_payload(&remote.bucket, b"old A");
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "new.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);
        let moved = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();

        // Recreate the historical state: the old path still agrees A but has
        // no installed cleanup transition yet. The peer replaces new.txt with
        // B before the very first collection cleanup pass. Lexical collection
        // visits new.txt first and imports B into its mutable overlay.
        let old_path = path("old.txt");
        let old_work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &old_path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        settle_adopted(
            &ctx,
            &old_path,
            &old_work,
            &item,
            5,
            Sha256Digest::of(b"old A"),
            &remote.bucket.etag("old.txt"),
        )
        .await
        .unwrap();
        remote.bucket.put("new.txt", b"peer B");
        let overlay = collect_ordinary(&ctx, &moved).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("new.txt")),
            Some(&(6, Sha256Digest::of(b"peer B"))),
            "the destination replacement is imported before old.txt is visited"
        );

        // B is not the committed rename destination's A. Verifying B must not
        // authorize removal of the only remaining A at old.txt.
        assert_eq!(remote.bucket.bytes_of("old.txt").unwrap(), b"old A");
        assert_eq!(remote.bucket.bytes_of("new.txt").unwrap(), b"peer B");
        let work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &old_path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = work.record.pending.unwrap();
        assert_eq!(pending.kind, TransitionKind::RenameCleanup);
        assert_eq!(pending.manual_action, None);
        let intended = pending.evidence.candidate.unwrap();
        assert_eq!(intended.size, 5);
        assert_eq!(intended.sha256, Sha256Digest::of(b"old A"));
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn rename_destination_replaced_after_put_returns_head_blocking_result() {
        // Fresh installation, an already-installed obligation, the
        // absent-old-source shortcut, and an inventory-overlay tombstone
        // survived by a local move must all block HEAD on the same external
        // destination replacement after the new-name PUT.
        for scenario in 0..4 {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let committed = adopt(&fixture, &ctx, &remote, &root, "old.txt", b"old!").await;
            let item = state_at(&committed, fixture.root_item, "old.txt");
            let operation = OperationId::new();
            let object = seed_payload(&remote.bucket, b"old!");
            let plan = plan_for(
                fixture.workspace,
                vec![RemoteOp {
                    record: ItemRecord {
                        name: "new.txt".to_owned(),
                        item_revision: operation,
                        location_operation: operation,
                        ..item.to_record()
                    },
                    change: ChangeKind::Location,
                    old_revision: Some(item.item_revision),
                }],
                vec![planned_version(
                    item.content_version_id.unwrap(),
                    object,
                    "new.txt",
                )],
            );

            let mut overlay = OrdinaryOverlay::default();
            if scenario == 3 {
                let deletion = OperationId::new();
                overlay.ops.push(RemoteOp {
                    record: ItemRecord {
                        deleted: true,
                        item_revision: deletion,
                        deletion_operation: Some(deletion),
                        ..item.to_record()
                    },
                    change: ChangeKind::Deletion,
                    old_revision: Some(item.item_revision),
                });
            }

            let publication = if scenario == 1 {
                let installed = publish_ordinary(
                    &ctx,
                    &committed,
                    &plan.remote_ops,
                    &plan.versions,
                    &OrdinaryOverlay::default(),
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                )
                .await
                .unwrap();
                assert_eq!(installed.manual, 1);
                let moved = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
                let paths = Occupancy::from_view(&moved, fixture.root_item).unwrap();
                let (destination, final_state) = paths.live_location(item.item_id).unwrap();
                let final_by_item =
                    BTreeMap::from([(item.item_id, (destination.clone(), final_state.clone()))]);
                remote.bucket.reupload_verify_of("new.txt", b"evil");
                let mut publication = OrdinaryPublication::default();
                cleanup_path(
                    &ctx,
                    &path("old.txt"),
                    &item,
                    &final_by_item,
                    &mut publication,
                )
                .await
                .unwrap();
                publication
            } else {
                if scenario >= 2 {
                    remote.bucket.direct_delete("old.txt");
                }
                // The first new-name GET proves absence before the PUT. Its
                // second GET is cleanup's final destination proof.
                remote.bucket.reupload_verify_of("new.txt", b"evil");
                publish_ordinary(
                    &ctx,
                    &committed,
                    &plan.remote_ops,
                    &plan.versions,
                    &overlay,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                )
                .await
                .unwrap()
            };
            assert_eq!(publication.cleanup_unlanded, 1, "scenario {scenario}");
            assert_eq!(publication.manual, 0, "scenario {scenario}");
            assert_eq!(remote.bucket.bytes_of("new.txt").unwrap(), b"evil");
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn observed_absence_delete_allows_rename_reproof_and_guards_destination() {
        // The Hub deletion is collected before publication, so the old path
        // already has the evidence-free Delete that a same-worker rename must
        // not mistake for a peer's content write. The destination proof still
        // decides whether the rename's HEAD may commit.
        for replaced_destination in [false, true] {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let committed = adopt(&fixture, &ctx, &remote, &root, "old.txt", b"old!").await;
            let item = state_at(&committed, fixture.root_item, "old.txt");

            remote.bucket.direct_delete("old.txt");
            let ordinary = collect_ordinary(&ctx, &committed).await.unwrap();
            assert!(
                ordinary
                    .ops
                    .iter()
                    .any(|op| op.record.item_id == item.item_id && op.record.deleted),
                "the direct Hub absence plans its tombstone"
            );
            let old_work = ordinary_agreement::load(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                &path("old.txt"),
                ctx.cancel,
            )
            .await
            .unwrap()
            .unwrap();
            assert!(old_work.staging.is_none());
            assert!(ordinary_agreement::observed_absence_delete(
                old_work.record.pending.as_ref().unwrap()
            ));

            let operation = OperationId::new();
            let object = seed_payload(&remote.bucket, b"old!");
            let plan = plan_for(
                fixture.workspace,
                vec![RemoteOp {
                    record: ItemRecord {
                        name: "new.txt".to_owned(),
                        item_revision: operation,
                        location_operation: operation,
                        ..item.to_record()
                    },
                    change: ChangeKind::Location,
                    old_revision: Some(item.item_revision),
                }],
                vec![planned_version(
                    item.content_version_id.unwrap(),
                    object,
                    "new.txt",
                )],
            );
            if replaced_destination {
                // The create lands, then a normal Hub client replaces the new
                // name before cleanup's final destination proof.
                remote.bucket.reupload_verify_of("new.txt", b"evil");
            }
            let publication = publish_ordinary(
                &ctx,
                &committed,
                &plan.remote_ops,
                &plan.versions,
                &ordinary,
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap();

            assert_eq!(publication.written, 1);
            assert_eq!(publication.unlanded, 0);
            assert_eq!(publication.manual, 0);
            assert_eq!(
                publication.cleanup_unlanded,
                if replaced_destination { 1 } else { 0 },
                "a replaced destination blocks HEAD; intact bytes permit it"
            );
            assert!(remote.bucket.bytes_of("old.txt").is_none());
            if replaced_destination {
                assert_eq!(remote.bucket.bytes_of("new.txt").unwrap(), b"evil");
                fixture.state.close().await.unwrap();
                continue;
            }

            assert_eq!(remote.bucket.bytes_of("new.txt").unwrap(), b"old!");
            let moved = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
            assert_eq!(
                state_at(&moved, fixture.root_item, "new.txt").item_id,
                item.item_id
            );
            let settled = collect_ordinary(&ctx, &moved).await.unwrap();
            assert!(
                settled.ops.is_empty(),
                "the committed move does not re-emit the old-path tombstone"
            );
            let old = agreement(&fixture, &path("old.txt")).await.unwrap();
            assert!(old.pending.is_none());
            assert!(matches!(old.agreed, AgreedState::Deleted(_)));
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn quarantined_cleanup_source_hides_durable_manual_instruction() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "old.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "old.txt");
        let operation = OperationId::new();
        let object = seed_payload(&remote.bucket, b"old!");
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "new.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "new.txt",
            )],
        );
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.manual, 1);
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        let old_path = path("old.txt");
        let installed = agreement(&fixture, &old_path).await.unwrap();
        assert!(manual_instruction(&installed).is_some());
        let shared_before = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;

        // The old name now holds different bytes and collides with another
        // exact Hub key under Windows case folding. Quarantine must preserve
        // both the visible collision and the replacement bytes, but not the
        // durable request to remove those bytes.
        remote.bucket.put("old.txt", b"replacement");
        remote.bucket.put("OLD.TXT", b"collision");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(overlay.conflicts.iter().any(|conflict| {
            conflict.key == "old.txt"
                && matches!(
                    &conflict.kind,
                    OrdinaryConflictKind::CaseCollision { with } if with == "OLD.TXT"
                )
        }));
        assert!(!overlay.adopted.contains_key(&old_path));
        assert_eq!(remote.bucket.bytes_of("old.txt").unwrap(), b"replacement");
        let local = agreement(&fixture, &old_path).await.unwrap();
        assert!(local.pending.as_ref().unwrap().manual_action.is_none());
        assert!(manual_instruction(&local).is_none());
        assert!(
            fixture
                .account
                .list_pending_manual_path_agreements(fixture.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        let shared_after = remote
            .read_sync_record(&old_path, &cancel)
            .await
            .unwrap()
            .unwrap()
            .bytes;
        assert_eq!(
            shared_before, shared_after,
            "quarantine suppresses only the local status projection"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn changed_cleanup_source_stays_suppressed_when_withdrawal_cas_loses() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    deleted: true,
                    item_revision: operation,
                    deletion_operation: Some(operation),
                    ..item.to_record()
                },
                change: ChangeKind::Deletion,
                old_revision: Some(item.item_revision),
            }],
            vec![],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_some()
        );

        remote.bucket.race_record_of("a.txt");
        remote.bucket.put("a.txt", b"evil");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "local withdrawal survives the failed shared CAS"
        );
        let reopened = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            reopened.record.pending.unwrap().manual_action.is_some(),
            "the peer's shared revision is untouched"
        );
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "reopening cannot resurrect the unsafe local instruction"
        );
        assert!(
            fixture
                .account
                .list_pending_manual_path_agreements(fixture.connection, 10)
                .await
                .unwrap()
                .is_empty()
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn missing_rename_destination_stays_suppressed_when_withdrawal_cas_loses() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let operation = OperationId::new();
        let object = seed_payload(&remote.bucket, b"old!");
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: ItemRecord {
                    name: "b.txt".to_owned(),
                    item_revision: operation,
                    location_operation: operation,
                    ..item.to_record()
                },
                change: ChangeKind::Location,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(
                item.content_version_id.unwrap(),
                object,
                "b.txt",
            )],
        );
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &OrdinaryOverlay::default(),
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
        remote.bucket.direct_delete("b.txt");
        remote.bucket.race_record_of("a.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none()
        );
        ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap();
        assert!(
            agreement(&fixture, &path("a.txt"))
                .await
                .unwrap()
                .pending
                .unwrap()
                .manual_action
                .is_none(),
            "the missing destination cannot re-expose removal after reopen"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn cleanup_reproof_failure_stays_suppressed_after_reopen() {
        // Exercise both fallible proofs: a changed source validator on Delete,
        // and the rename destination GET after the source has revalidated.
        for rename in [false, true] {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(Default::default());
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
            let item = state_at(&committed, fixture.root_item, "a.txt");
            let operation = OperationId::new();
            let (record, change, versions) = if rename {
                let object = seed_payload(&remote.bucket, b"old!");
                (
                    ItemRecord {
                        name: "b.txt".to_owned(),
                        item_revision: operation,
                        location_operation: operation,
                        ..item.to_record()
                    },
                    ChangeKind::Location,
                    vec![planned_version(
                        item.content_version_id.unwrap(),
                        object,
                        "b.txt",
                    )],
                )
            } else {
                (
                    ItemRecord {
                        deleted: true,
                        item_revision: operation,
                        deletion_operation: Some(operation),
                        ..item.to_record()
                    },
                    ChangeKind::Deletion,
                    vec![],
                )
            };
            let plan = plan_for(
                fixture.workspace,
                vec![RemoteOp {
                    record,
                    change,
                    old_revision: Some(item.item_revision),
                }],
                versions,
            );
            publish_ordinary(
                &ctx,
                &committed,
                &plan.remote_ops,
                &plan.versions,
                &OrdinaryOverlay::default(),
                &BTreeSet::new(),
                &BTreeMap::new(),
            )
            .await
            .unwrap();
            let committed = apply_ops(&committed, &plan.remote_ops, &plan.versions).unwrap();
            assert!(
                agreement(&fixture, &path("a.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_some()
            );

            if rename {
                remote.bucket.put("a.txt", b"old!");
                remote.bucket.fail_stream_of("b.txt");
            } else {
                remote.bucket.put("a.txt", b"evil");
                remote.bucket.fail_stream_of("a.txt");
            }
            let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
            assert!(overlay.drift >= 1);
            assert!(
                agreement(&fixture, &path("a.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_none(),
                "a failed GET cannot leave a destructive status row"
            );
            let shared = ordinary_agreement::load(
                ctx.state,
                ctx.remote,
                ctx.connection,
                &ctx.binding,
                &path("a.txt"),
                ctx.cancel,
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                shared.record.pending.unwrap().manual_action.is_some(),
                "reproof failure does not mutate the shared recovery evidence"
            );
            assert!(
                agreement(&fixture, &path("a.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_none(),
                "reopening cannot resurrect the unproven instruction"
            );

            if !rename {
                remote.bucket.put("a.txt", b"old!");
            }
            collect_ordinary(&ctx, &committed).await.unwrap();
            assert!(
                agreement(&fixture, &path("a.txt"))
                    .await
                    .unwrap()
                    .pending
                    .unwrap()
                    .manual_action
                    .is_some(),
                "only complete positive source and destination proof restores it"
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn replay_get_releases_interrupted_put_source_before_next_child_and_head() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let a_path = path("a.txt");
        let a_item = ItemId::new();
        let a_version = VersionId::new();
        let a_operation = OperationId::new();
        let a_object = seed_payload(&remote.bucket, b"one!");
        let a_display = planned_version(a_version, a_object.clone(), "a.txt").display;

        // Recreate the crash boundary exactly: the first child's PUT landed,
        // but its result validator was never persisted and its Ready source
        // still occupies the complete one-file budget.
        let work = record_publish_pending(
            &ctx,
            &a_path,
            None,
            a_item,
            a_version,
            a_operation,
            Some(a_display.clone()),
            None,
            None,
            4,
            Sha256Digest::of(b"one!"),
            TransitionKind::Publish,
            None,
            None,
            Some(&a_object),
        )
        .await
        .unwrap();
        let previous = work.staging.clone().unwrap();
        let mut staged = previous.clone();
        let snapshot = stage_retained(&ctx, &a_object, &mut staged).await.unwrap();
        let work = persist_write_staging(&ctx, &a_path, &work, &previous, &staged)
            .await
            .unwrap();
        let written = match ctx
            .remote
            .write_ordinary(&a_path, OrdinaryGuard::Create, &snapshot, ctx.cancel)
            .await
            .unwrap()
        {
            OrdinaryWriteOutcome::Committed(written) => written,
            _ => panic!("the first child PUT must land"),
        };
        assert!(snapshot.path.exists());
        assert_eq!(
            crate::sync::capture::retained_staging_bytes(&fixture.account)
                .await
                .unwrap(),
            4
        );

        // HEAD lost its race, so collection replays the landed mutation. Its
        // digest-proving GET persists the validator and frees the source.
        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&a_path),
            Some(&(4, Sha256Digest::of(b"one!")))
        );
        assert_eq!(
            fixture
                .account
                .snapshot(fixture.connection, snapshot.snapshot_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(!snapshot.path.exists());
        let recovered = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &a_path,
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let evidence = recovered.staging.unwrap();
        assert_eq!(evidence.validator, Some(written.validator));
        assert_eq!(evidence.snapshot_id, None);
        assert_eq!(
            evidence.operation_id,
            *work.record.pending.unwrap().operation_id.as_uuid()
        );

        // The same batch's next child now fits and publishes. No unlanded or
        // cleanup barrier remains, so the existing HEAD gate can proceed.
        let b_item = ItemId::new();
        let b_version = VersionId::new();
        let b_operation = OperationId::new();
        let b_object = seed_payload(&remote.bucket, b"two!");
        let plan = plan_for(
            fixture.workspace,
            vec![
                RemoteOp {
                    record: file_record(a_item, fixture.root_item, "a.txt", a_version, a_operation),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
                RemoteOp {
                    record: file_record(b_item, fixture.root_item, "b.txt", b_version, b_operation),
                    change: ChangeKind::Create,
                    old_revision: None,
                },
            ],
            vec![
                planned_version(a_version, a_object, "a.txt"),
                planned_version(b_version, b_object, "b.txt"),
            ],
        );
        let publication = publish_ordinary(
            &ctx,
            &root,
            &plan.remote_ops,
            &plan.versions,
            &overlay,
            &BTreeSet::new(),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.written, 1);
        assert_eq!(publication.unlanded, 0);
        assert_eq!(publication.cleanup_unlanded, 0);
        assert_eq!(remote.bucket.bytes_of("a.txt").unwrap(), b"one!");
        assert_eq!(remote.bucket.bytes_of("b.txt").unwrap(), b"two!");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn superseded_restore_releases_staging_before_winner_import() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let restored = seed_payload(&remote.bucket, b"hist");
        let version = VersionId::new();
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, fixture.root_item, "a.txt", version, operation),
                change: ChangeKind::Content,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(version, restored.clone(), "a.txt")],
        );
        let guard = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"old!"),
            remote.bucket.etag("a.txt"),
        );
        // The winner replaces the destination after planning, so the guarded
        // restore PUT fails without landing and retains its staged source.
        remote.bucket.put("a.txt", b"win!");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard,
            &BTreeSet::from([item.item_id]),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        let restore_work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let restore_pending = restore_work.record.pending.clone().unwrap();
        let restore_snapshot = restore_work
            .staging
            .as_ref()
            .and_then(|staging| staging.snapshot_id)
            .unwrap();

        // Force the superseding adoption's first CAS to lose. The old restore
        // source must already be released, while its immutable object and
        // operation evidence still describe the pending restore.
        remote.bucket.race_record_of("a.txt");
        let blocked = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(blocked.drift >= 1);
        assert!(!blocked.adopted.contains_key(&path("a.txt")));
        let interrupted = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let pending = interrupted.record.pending.clone().unwrap();
        assert_eq!(pending.kind, TransitionKind::Restore);
        assert_eq!(pending.operation_id, restore_pending.operation_id);
        let evidence = interrupted.staging.as_ref().unwrap();
        assert_eq!(evidence.snapshot_id, None);
        assert_eq!(evidence.object.as_ref(), Some(&restored));
        assert_eq!(
            evidence.operation_id,
            *restore_pending.operation_id.as_uuid()
        );
        assert_eq!(
            fixture
                .account
                .snapshot(
                    fixture.connection,
                    SnapshotId::from_uuid(restore_snapshot).unwrap(),
                )
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );

        remote.bucket.raced_records.lock().unwrap().remove("a.txt");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")),
            Some(&(4, Sha256Digest::of(b"win!")))
        );
        assert!(
            remote
                .bucket
                .payloads
                .lock()
                .unwrap()
                .contains_key(&restored.key.to_string()),
            "the immutable restored payload is never rewritten or discarded"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn replacement_pre_cas_journal_reopens_both_bindings_and_imports_winner() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let committed = adopt(&fixture, &ctx, &remote, &root, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let restored = seed_payload(&remote.bucket, b"hist");
        let restore_version = VersionId::new();
        let restore_catalog_operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(
                    item.item_id,
                    fixture.root_item,
                    "a.txt",
                    restore_version,
                    restore_catalog_operation,
                ),
                change: ChangeKind::Content,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(restore_version, restored.clone(), "a.txt")],
        );
        let guard = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"old!"),
            remote.bucket.etag("a.txt"),
        );
        remote.bucket.put("a.txt", b"win!");
        publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard,
            &BTreeSet::from([item.item_id]),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        let restore_work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let restore_operation = restore_work.record.pending.as_ref().unwrap().operation_id;
        let restore_snapshot = restore_work
            .staging
            .as_ref()
            .and_then(|staging| staging.snapshot_id)
            .unwrap();
        let restore_work = release_superseded_put_source(&ctx, &path("a.txt"), &restore_work)
            .await
            .unwrap();

        // Stage and journal the external winner, then stop before its shared
        // CAS. The authoritative shared record must continue to name Restore.
        let winner_operation = OperationId::new();
        let winner_upload = UploadId::new();
        let winner_version = VersionId::new();
        let mut winner_staging =
            ordinary_agreement::staging(winner_operation, winner_upload, winner_version);
        let winner_snapshot = stage_download(&ctx, &path("a.txt"), &mut winner_staging)
            .await
            .unwrap()
            .snapshot_id;
        let observed = ctx
            .remote
            .observe_ordinary(&path("a.txt"), ctx.cancel)
            .await
            .unwrap()
            .unwrap();
        winner_staging.validator = Some(observed.validator.clone());
        winner_staging.item_id = Some(*item.item_id.as_uuid());
        winner_staging.display_time = Some("2026-12-03T00:00:00Z".to_owned());
        winner_staging.display_name = Some("a.txt".to_owned());
        let winner_pending = PendingTransition {
            operation_id: winner_operation,
            kind: TransitionKind::Adopt,
            desired: DesiredState::Content {
                size: 4,
                sha256: Sha256Digest::of(b"win!"),
            },
            evidence: TransitionEvidence {
                candidate: Some(ordinary_agreement::candidate(
                    4,
                    Sha256Digest::of(b"win!"),
                    winner_upload,
                )),
                destination: Some(ordinary_agreement::destination(
                    &observed,
                    Sha256Digest::of(b"win!"),
                )),
            },
            intent: Some(hfdrive_core::path_agreement::TransitionIntent {
                item_id: item.item_id,
                version_id: winner_version,
                catalog_operation: winner_operation,
            }),
            manual_action: None,
        };
        let winner_record = ordinary_agreement::next_record(
            Some(&restore_work),
            &path("a.txt"),
            &ctx.binding,
            restore_work.record.agreed.clone(),
            Some(winner_pending),
        )
        .unwrap();
        ordinary_agreement::journal_transition(
            ctx.state,
            ctx.connection,
            &path("a.txt"),
            Some(&restore_work),
            &winner_record,
            &winner_staging,
        )
        .await
        .unwrap();
        let shared = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            shared.record.pending.as_ref().unwrap().kind,
            TransitionKind::Restore
        );
        assert_eq!(
            shared.record.pending.as_ref().unwrap().operation_id,
            restore_operation
        );
        let previous = shared.staging.as_ref().unwrap();
        assert_eq!(previous.operation_id, *restore_operation.as_uuid());
        assert_eq!(previous.object.as_ref(), Some(&restored));
        assert_eq!(
            previous
                .pre_cas_replacement
                .as_ref()
                .map(|staging| staging.operation_id),
            Some(*winner_operation.as_uuid())
        );

        // An earlier-sorting second path now asks for the same one-file
        // budget. Reclamation must recognize the secondary pre-CAS binding:
        // it cannot free the journaled winner to admit this unrelated file.
        remote.bucket.put("0.txt", b"else");
        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert!(
            !overlay.adopted.contains_key(&path("0.txt")),
            "the unrelated path waits instead of reclaiming the owned winner"
        );
        assert_eq!(
            overlay.adopted.get(&path("a.txt")),
            Some(&(4, Sha256Digest::of(b"win!")))
        );
        let installed = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            installed.record.pending.as_ref().unwrap().kind,
            TransitionKind::Adopt
        );
        assert_eq!(
            installed.record.pending.as_ref().unwrap().operation_id,
            winner_operation
        );
        assert!(
            installed
                .staging
                .as_ref()
                .is_some_and(|staging| staging.pre_cas_replacement.is_none())
        );
        assert_eq!(
            installed
                .staging
                .as_ref()
                .and_then(|staging| staging.snapshot_id),
            Some(*winner_snapshot.as_uuid()),
            "the two-path one-file budget reuses the journaled winner take"
        );
        assert_eq!(
            fixture
                .account
                .snapshot(
                    fixture.connection,
                    SnapshotId::from_uuid(restore_snapshot).unwrap(),
                )
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(
            remote
                .bucket
                .payloads
                .lock()
                .unwrap()
                .contains_key(&restored.key.to_string())
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn safe_elsewhere_releases_resolved_conflict_put_source_before_winner_import() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        // The historical bytes are already safe at a sibling. The resolved
        // conflict side is classified Restore by publication, so its old PUT
        // source must be released before the safe_elsewhere winner import too.
        let committed = adopt(&fixture, &ctx, &remote, &root, "sibling.txt", b"hist").await;
        let committed = adopt(&fixture, &ctx, &remote, &committed, "a.txt", b"old!").await;
        let item = state_at(&committed, fixture.root_item, "a.txt");
        let restored = seed_payload(&remote.bucket, b"hist");
        let version = VersionId::new();
        let operation = OperationId::new();
        let plan = plan_for(
            fixture.workspace,
            vec![RemoteOp {
                record: file_record(item.item_id, fixture.root_item, "a.txt", version, operation),
                change: ChangeKind::Content,
                old_revision: Some(item.item_revision),
            }],
            vec![planned_version(version, restored.clone(), "a.txt")],
        );
        let guard = frozen_overlay(
            &path("a.txt"),
            4,
            Sha256Digest::of(b"old!"),
            remote.bucket.etag("a.txt"),
        );
        remote.bucket.put("a.txt", b"win!");
        let publication = publish_ordinary(
            &ctx,
            &committed,
            &plan.remote_ops,
            &plan.versions,
            &guard,
            &BTreeSet::from([item.item_id]),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(publication.unlanded, 1);
        let restore_work = ordinary_agreement::load(
            ctx.state,
            ctx.remote,
            ctx.connection,
            &ctx.binding,
            &path("a.txt"),
            ctx.cancel,
        )
        .await
        .unwrap()
        .unwrap();
        let restore_snapshot = restore_work
            .staging
            .as_ref()
            .and_then(|staging| staging.snapshot_id)
            .unwrap();

        let overlay = collect_ordinary(&ctx, &committed).await.unwrap();
        assert_eq!(
            overlay.adopted.get(&path("a.txt")),
            Some(&(4, Sha256Digest::of(b"win!")))
        );
        assert_eq!(
            fixture
                .account
                .snapshot(
                    fixture.connection,
                    SnapshotId::from_uuid(restore_snapshot).unwrap(),
                )
                .await
                .unwrap()
                .unwrap()
                .status,
            hfdrive_state::SnapshotStatus::Released
        );
        assert!(
            remote
                .bucket
                .payloads
                .lock()
                .unwrap()
                .contains_key(&restored.key.to_string()),
            "releasing the PUT copy never discards its immutable payload binding"
        );
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn full_interrupted_ordinary_registrations_are_reclaimed_under_one_file_budget() {
        for bind in [false, true] {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: 4,
                minimum_free_bytes: 0,
                ..Default::default()
            });
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let source = path("a.txt");
            remote.bucket.put("a.txt", b"data");
            let interrupted = SnapshotId::new();
            let staged = ordinary_agreement::staged_path(fixture.directory.path(), interrupted);
            std::fs::write(&staged, b"data").unwrap();
            fixture
                .account
                .begin_snapshot(fixture.connection, interrupted, staged.clone())
                .await
                .unwrap();
            if bind {
                fixture
                    .account
                    .bind_snapshot_operation(fixture.connection, interrupted, OperationId::new())
                    .await
                    .unwrap();
            }
            assert_eq!(
                crate::sync::capture::retained_staging_bytes(&fixture.account)
                    .await
                    .unwrap(),
                4,
                "the full Capturing file occupies durable budget before Ready"
            );

            let overlay = collect_ordinary(&ctx, &root).await.unwrap();
            assert_eq!(
                overlay.adopted.get(&source),
                Some(&(4, Sha256Digest::of(b"data")))
            );
            assert_eq!(
                fixture
                    .account
                    .snapshot(fixture.connection, interrupted)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                hfdrive_state::SnapshotStatus::Released
            );
            assert!(!staged.exists());
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn partial_ordinary_streams_are_reclaimed_after_restart() {
        for retained in [false, true] {
            let fixture = connection_fixture().await;
            let remote = EngineRemote::default();
            let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: 4,
                minimum_free_bytes: 0,
                ..Default::default()
            });
            let cancel = CancellationToken::new();
            let root = view(vec![root_state(fixture.root_item)]);
            let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
            let interrupted = SnapshotId::new();
            let staged = ordinary_agreement::staged_path(fixture.directory.path(), interrupted);
            // The process stops after begin/bind but after only two of four
            // bytes reach disk: exactly the registration-before-write window.
            std::fs::write(&staged, b"da").unwrap();
            fixture
                .account
                .begin_snapshot(fixture.connection, interrupted, staged.clone())
                .await
                .unwrap();
            fixture
                .account
                .bind_snapshot_operation(fixture.connection, interrupted, OperationId::new())
                .await
                .unwrap();

            if retained {
                let object = seed_payload(&remote.bucket, b"data");
                let mut evidence = ordinary_agreement::staging(
                    OperationId::new(),
                    object.key.upload_id(),
                    VersionId::new(),
                );
                let snapshot = stage_retained(&ctx, &object, &mut evidence).await.unwrap();
                assert_eq!(snapshot.size, 4);
            } else {
                remote.bucket.put("a.txt", b"data");
                let overlay = collect_ordinary(&ctx, &root).await.unwrap();
                assert_eq!(
                    overlay.adopted.get(&path("a.txt")),
                    Some(&(4, Sha256Digest::of(b"data")))
                );
            }
            assert_eq!(
                fixture
                    .account
                    .snapshot(fixture.connection, interrupted)
                    .await
                    .unwrap()
                    .unwrap()
                    .status,
                hfdrive_state::SnapshotStatus::Released
            );
            assert!(
                !staged.exists(),
                "the partial physical file cannot leak across reopen"
            );
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn ordinary_registration_reclaim_distinguishes_not_found_from_other_io_errors() {
        for directory_instead_of_file in [false, true] {
            let fixture = connection_fixture().await;
            let interrupted = SnapshotId::new();
            let staged = ordinary_agreement::staged_path(fixture.directory.path(), interrupted);
            if directory_instead_of_file {
                // Opening or reading a directory fails with an error other
                // than NotFound on every supported host. It is not proof that
                // the interrupted registration's file is absent.
                std::fs::create_dir(&staged).unwrap();
            }
            fixture
                .account
                .begin_snapshot(fixture.connection, interrupted, staged.clone())
                .await
                .unwrap();
            fixture
                .account
                .bind_snapshot_operation(fixture.connection, interrupted, OperationId::new())
                .await
                .unwrap();

            let released = reclaim_unowned_ordinary_snapshots(
                &fixture.account,
                fixture.connection,
                fixture.directory.path(),
            )
            .await
            .unwrap();
            let row = fixture
                .account
                .snapshot(fixture.connection, interrupted)
                .await
                .unwrap()
                .unwrap();
            if directory_instead_of_file {
                assert!(!released);
                assert_eq!(row.status, hfdrive_state::SnapshotStatus::Capturing);
                assert!(staged.is_dir());
            } else {
                assert!(released, "a registration with no file is reclaimable");
                assert_eq!(row.status, hfdrive_state::SnapshotStatus::Released);
                assert!(!staged.exists());
            }
            fixture.state.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn ordinary_registration_recovery_never_reclaims_local_capturing_rows() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 4,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let root = view(vec![root_state(fixture.root_item)]);
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        remote.bucket.put("a.txt", b"data");
        let local = SnapshotId::new();
        let local_path = fixture.directory.path().join(format!("{local}.snap"));
        std::fs::write(&local_path, b"data").unwrap();
        fixture
            .account
            .begin_snapshot(fixture.connection, local, local_path.clone())
            .await
            .unwrap();
        fixture
            .account
            .bind_snapshot_operation(fixture.connection, local, OperationId::new())
            .await
            .unwrap();

        let overlay = collect_ordinary(&ctx, &root).await.unwrap();
        assert!(overlay.drift >= 1);
        assert!(!overlay.adopted.contains_key(&path("a.txt")));
        let row = fixture
            .account
            .snapshot(fixture.connection, local)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.status, hfdrive_state::SnapshotStatus::Capturing);
        assert_eq!(std::fs::read(&local_path).unwrap(), b"data");
        fixture.state.close().await.unwrap();
    }

    #[tokio::test]
    async fn ordinary_retain_upload_permit_wait_preserves_cancellation() {
        let fixture = connection_fixture().await;
        let remote = EngineRemote::default();
        let scheduler = Scheduler::new(crate::scheduler::SchedulerConfig {
            upload_concurrency: 1,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let ctx = context(&fixture, &remote, &scheduler, &cancel, true);
        let held = scheduler
            .acquire_upload(
                WorkClass::LocalEdit,
                *fixture.connection.as_uuid(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        let snapshot = staged_source(&fixture, UploadId::new(), b"data");
        let (result, ()) = tokio::join!(retain(&ctx, &snapshot, OperationId::new()), async {
            // The only upload permit is held, so the first poll queues
            // retain's actual permit wait before this cancellation lands.
            tokio::task::yield_now().await;
            cancel.cancel();
        });
        let error = result.unwrap_err();
        assert!(matches!(
            error,
            OrdinaryError::Remote(RemoteError::Cancelled)
        ));
        assert!(remote.bucket.payloads.lock().unwrap().is_empty());
        drop(held);
        fixture.state.close().await.unwrap();
    }

    fn state_at(view: &CatalogView, root_item: ItemId, key: &str) -> ItemState {
        crate::sync::ordinary::catalog_paths(view, root_item)
            .unwrap()
            .get(&path(key))
            .unwrap()
            .clone()
    }

    /// A second device for one workspace: its own durable state and local
    /// root, the exact same owner/bucket/workspace/root binding.
    async fn device_fixture(
        workspace: hfdrive_core::ids::WorkspaceId,
        root_item: ItemId,
    ) -> TestConnection {
        use hfdrive_core::ids::AccountKey;
        use hfdrive_core::storage::{
            BucketBinding, BucketId, BucketName, DriveBinding, Namespace, OwnerId, OwnerKind,
            RemotePrefix,
        };
        use hfdrive_state::{
            AccountRecord, AccountStatus, ConnectionMode, CredentialRef, SetupDraft, StatePaths,
            StateStore,
        };
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("drive");
        std::fs::create_dir(&root).unwrap();
        let state = StateStore::open(StatePaths::new(directory.path().join("state")))
            .await
            .unwrap();
        let key = AccountKey::from_subject("https://huggingface.co", "sync-fixture");
        state
            .record_account(AccountRecord {
                account_key: key,
                issuer: "https://huggingface.co".to_owned(),
                subject: "sync-fixture".to_owned(),
                namespace: "test-user".to_owned(),
                credential_ref: CredentialRef("oauth.cred".to_owned()),
                auth_epoch: 0,
                status: AccountStatus::Active,
            })
            .await
            .unwrap();
        let setup = state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key: key,
                initialize: false,
                binding: DriveBinding {
                    account_key: key,
                    workspace_id: workspace,
                    bucket: BucketBinding {
                        bucket_id: BucketId::new("test-bucket".to_owned()).unwrap(),
                        bucket_name: BucketName::new("test-bucket".to_owned()).unwrap(),
                        owner_id: OwnerId::new("test-owner".to_owned()).unwrap(),
                        owner_kind: OwnerKind::Personal,
                        owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
                    },
                    prefix: RemotePrefix::workspace(),
                },
            })
            .await
            .unwrap();
        state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({ "root_item_id": root_item.to_string() }),
                root.clone(),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        state.finalize_setup(setup.setup_id).await.unwrap();
        let account = state.open_account(key).await.unwrap();
        account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: setup.connection_id,
                item_id: root_item,
                parent_id: None,
                name: String::new(),
                name_key: String::new(),
                kind: hfdrive_state::ItemKind::Directory,
                revision: OperationId::new(),
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        TestConnection {
            directory,
            root,
            state,
            account,
            connection: setup.connection_id,
            workspace,
            root_item,
            plan_cache: crate::sync::plan::PlanCache::default(),
        }
    }
}
