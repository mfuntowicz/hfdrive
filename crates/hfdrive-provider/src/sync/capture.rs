//! Stable whole-file capture: materialize, then read one coherent immutable
//! snapshot into the account/drive staging area.
//!
//! The capture boundary is what makes an upload honest:
//!
//! * a partially hydrated placeholder is **fully materialized from its bound
//!   immutable version first** — holes are never uploaded as zeroes;
//! * a **verified owned HFDR placeholder** is recaptured in place from its
//!   edited local bytes and bound to its own item/workspace identity; a
//!   foreign reparse point (junction, symlink, another provider's
//!   placeholder) is rejected and never followed;
//! * before any byte of an accepted source is read, its **pending placeholder
//!   transition** runs: an owned placeholder is marked explicitly not-in-sync
//!   for the pending publication, and a plain local file awaiting its first
//!   publication is converted into a resident placeholder carrying the
//!   version identity the durable intent already stores — without marking it
//!   in-sync, so the file stays dirty until the post-commit transition. Both
//!   are guarded by the accepted observation (a replaced or newer file
//!   refuses without changing bytes or state) and both stamp a USN that is
//!   rebound into the capture evidence/observation, so no publication guard
//!   ever matches against a stale one;
//! * the capture reads exactly the file its gate observed: the capture's
//!   expected observation is taken at this boundary after materialization and
//!   bound to the coherent handle, so a replacement — a substituted plain
//!   file or a link at the path — fails the identity binding before any
//!   payload byte is read or staged;
//! * the source is opened denying concurrent write and delete, its stable
//!   identity/size/mtime/USN are recorded as [`CaptureEvidence`], and the
//!   staged file is flushed (`FlushFileBuffers`) before it is referenced by
//!   durable state;
//! * the coherent read is bound to the state observed at capture entry: a
//!   path replacement in that window — even an ordinary file, even a
//!   same-size/same-timestamp one — is drift ([`FsError::IdentityChanged`],
//!   retried after re-observation), never accepted snapshot bytes. So is any
//!   length change: a source that grew past the bytes admission reserved for
//!   is refused before the coherent read, never staged past its reservation;
//! * admission is charged for the capture's own bytes plus the durable
//!   occupancy every retained `Capturing`/`Ready` snapshot already holds —
//!   reconstructed from state on every capture, so it survives a restart —
//!   against the **staging** volume's free space (`minimum_free_bytes`);
//!   exceeding it stops new captures but never deletes or reclaims staged
//!   snapshots or dirty work;
//! * the retained-occupancy sample, the staging reservation and the capture's
//!   completion are **one serialized critical section**
//!   ([`Scheduler::staging_admission`]): the admission guard is held until the
//!   snapshot is `Ready`, so a concurrent capture can never sample occupancy
//!   before that — nor admit against a stale pre-capture zero;
//! * retryable failures (sharing, disk space, identity drift, partially
//!   materialized sources) retain the durable intent for retry; nothing is
//!   uploaded and nothing is marked clean.

use std::path::{Path, PathBuf};

use hfdrive_core::ids::{ItemId, OperationId, SnapshotId, WorkspaceId};
use hfdrive_state::{AccountStore, RetryClass};
use hfdrive_windows::cfapi::identity::PlaceholderIdentity;
use hfdrive_windows::filesystem::FsError;
use hfdrive_windows::filesystem::snapshot::{PlaceholderPolicy, capture_snapshot_with};
use hfdrive_windows::filesystem::volume::{FileState, query_file_state};
use tokio_util::sync::CancellationToken;

use crate::scheduler::{Scheduler, WorkClass};
use crate::sync::outbox::{CaptureEvidence, StagedPayload};

/// What the caller observed before deciding to capture; the capture verifies
/// the file has not drifted away from it.
pub struct CaptureRequest {
    pub connection_id: hfdrive_core::ids::ConnectionId,
    pub source: PathBuf,
    pub staging_dir: PathBuf,
    pub item_id: hfdrive_core::ids::ItemId,
    pub operation_id: OperationId,
    pub snapshot_id: SnapshotId,
    /// The payload key identity persisted at intent time (`objects/<uuid>`).
    pub upload_id: hfdrive_core::ids::UploadId,
    /// The state observed when the intent was created, when known. It binds
    /// the intent to one file (identity only: materialization may legitimately
    /// advance the USN); the capture additionally takes its own real
    /// post-materialization observation and refuses any replacement — plain
    /// file or link — before payload use.
    pub expected: Option<FileState>,
    /// The connection's workspace: a recaptured placeholder must belong to
    /// it, or the capture is refused and re-observed — never re-bound.
    pub workspace: WorkspaceId,
}

/// A fully staged, flushed, hash-verified payload with its binding evidence.
pub struct CapturedPayload {
    pub staged: StagedPayload,
    pub evidence: CaptureEvidence,
    pub warnings: Vec<hfdrive_windows::filesystem::SnapshotWarning>,
}

/// Capture failure classification. `Retry` keeps the intent and its
/// generation; `Blocked` needs a user-visible action; `Missing` means the
/// source disappeared mid-capture and must be re-observed (never uploaded,
/// never deleted).
#[derive(Debug, thiserror::Error)]
pub enum CaptureFailure {
    #[error("capture will be retried: {0}")]
    Retry(FsError),
    #[error("capture is blocked: {0}")]
    Blocked(&'static str),
    #[error("the source disappeared before capture")]
    Missing,
    #[error("capture was cancelled")]
    Cancelled,
    /// Staging admission refused the capture. `code` is the classified
    /// scheduler class (`work_errors::codes`), `detail` a safe description.
    #[error("staging admission failed: {detail}")]
    Admission { code: &'static str, detail: String },
}

impl CaptureFailure {
    pub fn retry_class(&self) -> RetryClass {
        match self {
            CaptureFailure::Retry(_) => RetryClass::Backoff,
            CaptureFailure::Blocked(_) => RetryClass::NeedsUser,
            CaptureFailure::Missing => RetryClass::None,
            CaptureFailure::Cancelled => RetryClass::None,
            CaptureFailure::Admission { .. } => RetryClass::Backoff,
        }
    }

    /// The classified stable error code of this failure, for the durable
    /// work-error record. Cancellation is reported as such and is never
    /// recorded as a permanent failure by callers.
    pub fn error_code(&self) -> &'static str {
        crate::sync::work_errors::capture_code(self)
    }

    /// The safe detail text of this failure (static descriptions and
    /// structured error codes only — never tokens, URLs or payload bytes).
    pub fn detail(&self) -> String {
        self.to_string()
    }
}

/// Durable staging occupancy: the recorded sizes of every `Capturing`/`Ready`
/// snapshot the account still retains. Retired captures (`Consumed`/
/// `Released`) never count — their bytes are consumed or already gone — and a
/// capture whose size state has not recorded yet counts its staged file's
/// current length (`0` when it is not there). This is reconstructed from
/// state, never from live reservations, so retained snapshots keep blocking
/// admission after a restart.
pub(crate) fn retained_snapshot_bytes(snapshots: &[hfdrive_state::SnapshotRecord]) -> u64 {
    let mut bytes = 0u64;
    for snapshot in snapshots {
        if !matches!(
            snapshot.status,
            hfdrive_state::SnapshotStatus::Capturing | hfdrive_state::SnapshotStatus::Ready
        ) {
            continue;
        }
        let size = snapshot.size.unwrap_or_else(|| {
            std::fs::metadata(&snapshot.path)
                .map(|meta| meta.len())
                .unwrap_or(0)
        });
        bytes = bytes.saturating_add(size);
    }
    bytes
}

/// Account-wide durable staging occupancy: registered snapshots plus setup
/// captures retained before registration. Both journals are sampled inside
/// the scheduler's shared admission section, including after a restart.
pub(crate) async fn retained_staging_bytes(
    state: &AccountStore,
) -> Result<u64, hfdrive_state::StateError> {
    let mut snapshots = Vec::new();
    for connection in state.list_connections().await? {
        snapshots.extend(state.list_snapshots(connection.connection_id).await?);
    }
    let setup_bytes = crate::setup::retained_setup_capture_bytes(state).await?;
    Ok(retained_snapshot_bytes(&snapshots).saturating_add(setup_bytes))
}

/// Materializes `path` fully when it is not resident on disk. Uses the
/// provider's own placeholder hydration path so the fetch pipeline and its
/// ranges/integrity checks run unchanged.
pub fn materialize_first(path: &Path, state: &FileState) -> Result<(), CaptureFailure> {
    if !state.identity.may_not_be_materialized() {
        return Ok(());
    }
    if state.size == 0 {
        return Ok(());
    }
    let range = hfdrive_core::storage::ByteRange::new(0, state.size, state.size)
        .map_err(|_| CaptureFailure::Blocked("source size exceeds the immutable range bound"))?;
    hfdrive_windows::cfapi::ops::hydrate_range(path, range)
        .map_err(|_| CaptureFailure::Retry(FsError::NotMaterialized))?;
    // Re-check: hydration is asynchronous at the OS level; the capture below
    // is the authoritative materialization gate and will refuse again (and
    // retry later) if bytes are still not resident.
    Ok(())
}

/// Runs one coherent capture and journals its evidence. Durable ordering:
/// `begin_snapshot` (Capturing) -> `bind_snapshot_operation` (capture bound
/// to its operation) -> flushed staged file -> capture evidence (for upload-
/// owned captures) -> `complete_snapshot` (Ready). Nothing external is
/// referenced before the staged file is flushed.
pub async fn capture_local_change(
    state: &AccountStore,
    scheduler: &Scheduler,
    drive: uuid::Uuid,
    request: &CaptureRequest,
    cancel: &CancellationToken,
) -> Result<CapturedPayload, CaptureFailure> {
    capture_local_change_inner(state, scheduler, drive, request, cancel, false).await
}

/// Upload-owned capture: persist the exact source identity/USN before the
/// snapshot becomes Ready, closing the crash window between Ready and the
/// caller's transfer-journal write.
pub async fn capture_local_change_journaled(
    state: &AccountStore,
    scheduler: &Scheduler,
    drive: uuid::Uuid,
    request: &CaptureRequest,
    cancel: &CancellationToken,
) -> Result<CapturedPayload, CaptureFailure> {
    capture_local_change_inner(state, scheduler, drive, request, cancel, true).await
}

async fn capture_local_change_inner(
    state: &AccountStore,
    scheduler: &Scheduler,
    drive: uuid::Uuid,
    request: &CaptureRequest,
    cancel: &CancellationToken,
    journal_evidence: bool,
) -> Result<CapturedPayload, CaptureFailure> {
    // 1. Observed state, ownership gate and materialization gate.
    let live = query_file_state(&request.source).map_err(classify_missing)?;
    if let Some(expected) = &request.expected
        && (expected.identity.file_id != live.identity.file_id
            || expected.identity.volume_serial_number != live.identity.volume_serial_number)
    {
        // Atomic replacement or a different file: re-observe instead of
        // capturing against a stale identity.
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }
    // Ownership gate: only a verified owned HFDR placeholder of this
    // connection's workspace, carrying this very item's identity, is ever
    // recaptured in place. A foreign link — junction, symlink, another
    // provider's placeholder, a corrupt or cross-workspace HFDR record — is
    // rejected without being followed or read. The identity lookup is
    // consulted only for reparse points.
    let lookup = if live.identity.is_reparse_point() {
        hfdrive_windows::cfapi::ops::read_placeholder_identity(
            &request.source,
            Some(request.workspace),
        )
        .map_err(|_| ())
    } else {
        Ok(None)
    };
    let approved = gate_source(&live, lookup, request.workspace, request.item_id)?;
    materialize_first(&request.source, &live)?;
    if cancel.is_cancelled() {
        return Err(CaptureFailure::Cancelled);
    }

    // 2. Staging admission — **one serialized critical section**: the retained
    //    occupancy sample, the staging reservation and this capture's
    //    completion all run while the section is held, so a concurrent capture
    //    can never sample occupancy before this snapshot is `Ready` (nor admit
    //    against a stale pre-capture zero). The occupancy charged is the
    //    durable one every retained `Capturing`/`Ready` snapshot already holds
    //    — reconstructed from state on every attempt, so nothing transient has
    //    to survive a restart — plus this capture's own bytes, against the
    //    staging volume's free space (the staging dir, never the sync root).
    //    Pending snapshots are never reclaimed to satisfy admission: a capture
    //    that cannot fit is refused and its durable intent stays queued for
    //    retry. The guard is held to the end of this function — past the
    //    `Ready` boundary below.
    let _admission = scheduler
        .staging_admission(
            WorkClass::LocalEdit,
            drive,
            &request.staging_dir,
            live.size,
            async {
                let retained = retained_staging_bytes(state).await?;
                seams::after_retained_sample(retained);
                Ok::<u64, hfdrive_state::StateError>(retained)
            },
            cancel,
        )
        .await
        .map_err(|error| match error {
            crate::scheduler::StagingAdmissionError::RetainedOccupancy(error) => {
                CaptureFailure::Blocked(leak_state_error(&error))
            }
            crate::scheduler::StagingAdmissionError::Refused(error) => CaptureFailure::Admission {
                code: crate::sync::work_errors::schedule_code(&error),
                detail: error.to_string(),
            },
        })?;

    // 3. Durable capture intent, then the coherent read. The snapshot row is
    //    bound to its operation immediately after creation so the activity
    //    projection can prove this capture is really in flight for this work.
    let staged_path = request
        .staging_dir
        .join(format!("{}.snap", request.snapshot_id));
    match state
        .snapshot(request.connection_id, request.snapshot_id)
        .await
        .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?
    {
        None => {
            state
                .begin_snapshot(request.connection_id, request.snapshot_id, staged_path)
                .await
                .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;
            state
                .bind_snapshot_operation(
                    request.connection_id,
                    request.snapshot_id,
                    request.operation_id,
                )
                .await
                .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;
        }
        Some(row)
            if row.status == hfdrive_state::SnapshotStatus::Capturing
                && row.path == staged_path
                && row.size.is_none()
                && row.sha256.is_none()
                && row
                    .operation_id
                    .is_none_or(|operation| operation == request.operation_id) =>
        {
            // A retryable failure before capture evidence is not a snapshot.
            // Reuse its empty registration and let File::create truncate any
            // partial sink, rather than accumulating another Capturing row on
            // every writer/sharing failure. Evidence-bearing registrations
            // never come here: recovery must verify their original digest.
            if row.operation_id.is_none() {
                state
                    .bind_snapshot_operation(
                        request.connection_id,
                        request.snapshot_id,
                        request.operation_id,
                    )
                    .await
                    .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;
            }
        }
        Some(_) => {
            return Err(CaptureFailure::Blocked(
                "the capture registration is not reusable",
            ));
        }
    }

    // 3b. Bind the capture to a **real** expected observation taken at this
    //     boundary after materialization — never to `expected: None`'s "accept
    //     anything". The coherent read may only ever come from the file this
    //     observation describes: a replacement in the window since the gate —
    //     a substituted plain file or a link at the path — fails the identity
    //     binding before any payload byte is read or staged. The policy binds
    //     the read to the exact placeholder identity the gate approved, or
    //     refuses every reparse point for an ordinary file.
    seams::before_coherent_capture(&request.source);
    let mut observed = query_file_state(&request.source).map_err(classify_missing)?;
    let lookup_now = if observed.identity.is_reparse_point() {
        hfdrive_windows::cfapi::ops::read_placeholder_identity(
            &request.source,
            Some(request.workspace),
        )
        .map_err(|_| ())
    } else {
        Ok(None)
    };
    let mut policy = bind_capture_source(
        approved,
        &live,
        &observed,
        lookup_now,
        request.workspace,
        request.item_id,
    )?;

    // 3c. The pending placeholder transition — after the durable intent and
    //     the staging admission, and after the boundary accepted this exact
    //     object, but before any capture byte is read or staged. An already
    //     owned placeholder the capture accepted is marked **explicitly**
    //     not-in-sync for its pending publication; a plain local file awaiting
    //     its first publication is converted into a resident placeholder that
    //     carries the version identity the durable intent already stores and
    //     is **not** marked in-sync (it stays dirty until the post-commit
    //     transition). Both are guarded by exactly this accepted observation
    //     — a replaced or newer file refuses without changing bytes or state —
    //     and the USN they stamp is rebound into the capture
    //     evidence/observation below, so no publication guard ever matches
    //     against a stale one.
    let publication = pending_publication(
        state,
        request.connection_id,
        request.operation_id,
        request.workspace,
        request.item_id,
    )
    .await?;
    let mut rebound_usn = None;
    let mut expected_placeholder = approved;
    if let Some(transition) = pending_transition(approved, publication)
        && let PendingTransitionOutcome::Applied { usn } =
            apply_pending_transition(&request.source, &transition, &observed)?
    {
        // The transition is metadata-only: the source must still be the
        // same object with the same bytes, now carrying the placeholder
        // state the transition just stamped. This rebound observation —
        // including the actual post-transition USN — is what the coherent
        // read binds to.
        let rebound = query_file_state(&request.source).map_err(classify_missing)?;
        if rebound.identity.file_id != observed.identity.file_id
            || rebound.identity.volume_serial_number != observed.identity.volume_serial_number
            || rebound.size != observed.size
            || rebound.last_write_time_100ns != observed.last_write_time_100ns
            || usn.is_some_and(|stamped| stamped != 0 && rebound.usn != Some(stamped))
        {
            // The file moved past our own transition: re-observe instead
            // of binding the read to evidence that is already stale.
            return Err(CaptureFailure::Retry(FsError::IdentityChanged));
        }
        // Remember the provider's own stamp in the durable observation:
        // the watcher's USN comparison must never read it as a fresh local
        // edit. CFAPI can report a zero USN when the stamp did not change
        // the journal cursor; the rebound observation is the authoritative
        // post-transition cursor in that case.
        rebind_observation_usn(
            state,
            request.connection_id,
            request.item_id,
            transition.observed_generation(),
            rebound.usn,
        )
        .await?;
        rebound_usn = rebound.usn;
        observed = rebound;
        if let PendingTransition::Convert { identity, .. } = transition {
            // The source is our own placeholder now: the coherent read
            // may only come from exactly this identity — a substituted
            // plain target or another item's placeholder is refused
            // before any byte is read.
            expected_placeholder = Some(identity);
            policy = PlaceholderPolicy::RecaptureBound(identity);
        }
    }

    let staging_dir = request.staging_dir.clone();
    let source = request.source.clone();
    let snapshot_id = request.snapshot_id;
    // The coherent capture is bound to the **real** observation taken at step
    // 3b (the capture boundary, after materialization) and rebound by the
    // pending transition above — never to `expected: None`'s "accept
    // anything". The policy additionally binds the read to the exact
    // placeholder identity the gate approved or the transition created (or
    // refuses every reparse point for an ordinary file), so a replacement — a
    // substituted plain file or a link at the path — fails before any payload
    // byte is read or staged.
    let captured = tokio::task::spawn_blocking(move || {
        capture_snapshot_with(&source, &staging_dir, snapshot_id, Some(&observed), policy)
    })
    .await
    .map_err(|_| CaptureFailure::Cancelled)?;

    let captured = match captured {
        Ok(captured) => captured,
        Err(error) => {
            // A failed capture leaves the Capturing row for reconciliation
            // and the intent untouched; retryable classes are explicit.
            return Err(if error.retryable() {
                CaptureFailure::Retry(error)
            } else if matches!(error, FsError::Cancelled) {
                CaptureFailure::Cancelled
            } else if matches!(error, FsError::NotFound { .. }) {
                CaptureFailure::Missing
            } else {
                CaptureFailure::Blocked("capture refused the source file")
            });
        }
    };

    // 3d. The captured source must still be the one the ownership gate
    //     approved — or the exact placeholder the pending transition created:
    //     an owned placeholder that turned into something else mid-capture is
    //     drift, and its staged bytes are never bound to this work.
    if captured.evidence.placeholder != expected_placeholder {
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }

    // 4. The staged file is flushed; only now is it safe to reference.
    let mut evidence = CaptureEvidence {
        volume_serial_number: captured.evidence.state_after.identity.volume_serial_number,
        file_id: captured.evidence.state_after.identity.file_id,
        size: captured.size,
        last_write_time_100ns: captured.evidence.state_after.last_write_time_100ns,
        usn: captured.evidence.usn,
    };
    // The pending placeholder transition's stamped USN is the capture's own
    // bound observation USN (the coherent read verified it matches); rebind it
    // into the evidence explicitly so every post-commit publication guard
    // compares against the current one, never a stale pre-transition value.
    if let Some(stamped) = rebound_usn {
        evidence.rebind_usn(stamped);
    }
    if journal_evidence {
        let mut journal =
            crate::sync::publish::load_journal(state, request.connection_id, request.operation_id)
                .await
                .map_err(|_| CaptureFailure::Blocked("capture evidence could not be read"))?;
        journal.capture = Some(evidence.clone());
        crate::sync::publish::save_capture_journal(
            state,
            request.connection_id,
            request.operation_id,
            request.snapshot_id,
            captured.sha256,
            &journal,
        )
        .await
        .map_err(|_| CaptureFailure::Blocked("capture evidence could not be persisted"))?;
        seams::after_capture_evidence()?;
    }
    state
        .complete_snapshot(
            request.connection_id,
            request.snapshot_id,
            captured.size,
            captured.sha256,
        )
        .await
        .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;

    Ok(CapturedPayload {
        staged: StagedPayload {
            snapshot_id: request.snapshot_id,
            upload_id: request.upload_id,
            staged_path: captured.staged_path,
            size: captured.size,
            sha256: captured.sha256,
        },
        evidence,
        warnings: captured.evidence.warnings,
    })
}

fn classify_missing(error: FsError) -> CaptureFailure {
    match error {
        FsError::NotFound { .. } => CaptureFailure::Missing,
        error if error.retryable() => CaptureFailure::Retry(error),
        FsError::Cancelled => CaptureFailure::Cancelled,
        _ => CaptureFailure::Blocked("source file cannot be read"),
    }
}

/// Ownership gate at the capture boundary. Pure decision over the observed
/// state and the (reparse-only) identity lookup result:
///
/// * EFS and multiply linked sources are refused outright;
/// * a plain local file passes with no placeholder identity;
/// * a reparse point passes **only** as a verified owned HFDR placeholder of
///   this connection's workspace carrying this item's identity. A foreign
///   link, an unreadable identity, a cross-workspace record or a placeholder
///   of another item is rejected — a foreign link permanently, a stale
///   binding as retryable drift so the intent is re-observed, never rebound.
fn gate_source(
    live: &FileState,
    lookup: Result<Option<PlaceholderIdentity>, ()>,
    workspace: WorkspaceId,
    item_id: ItemId,
) -> Result<Option<PlaceholderIdentity>, CaptureFailure> {
    if live.identity.is_encrypted() {
        return Err(CaptureFailure::Blocked(
            "EFS-encrypted content is not synchronized",
        ));
    }
    if live.identity.has_multiple_links() {
        return Err(CaptureFailure::Blocked(
            "multiply linked files are not uploaded",
        ));
    }
    if !live.identity.is_reparse_point() {
        return Ok(None);
    }
    let placeholder = lookup
        .map_err(|_| CaptureFailure::Blocked("placeholder identity could not be verified"))?
        .ok_or(CaptureFailure::Blocked(
            "foreign reparse points are never uploaded",
        ))?;
    if placeholder.workspace != workspace {
        // An HFDR record from another workspace is never re-bound to this
        // connection's work.
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }
    if placeholder.item != item_id {
        // The path holds a different item's placeholder now: the intent is
        // stale and must be re-observed, never rebound to this work.
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }
    Ok(Some(placeholder))
}

/// Binds the coherent capture to the gate's verdict and the boundary
/// observation, and returns the placeholder policy the capture is checked
/// against ([`PlaceholderPolicy::RecaptureBound`] for the one approved
/// identity, [`PlaceholderPolicy::Refuse`] for an ordinary file).
///
/// The capture boundary re-observes the source after materialization; this
/// decision refuses anything that observation no longer shares with the
/// step-1 gate:
///
/// * the path must still name the same file **at the same length**: a
///   replacement since the gate — **even an ordinary file** — is
///   [`FsError::IdentityChanged`] drift: retried after re-observation,
///   never captured as this work's bytes. Any size change at all, growth or
///   shrink, means the bytes the admission reserved for are no longer the
///   bytes at the path, so the capture is refused before it can stage more
///   than the reservation covers;
/// * the ownership gate must reach the identical verdict for the boundary
///   observation. A plain target that became a placeholder or the reverse,
///   a placeholder of another item/workspace, or an identity that cannot be
///   verified right now is never rebound — the gate's own classification
///   applies, and a stale binding is retried as drift.
fn bind_capture_source(
    approved: Option<PlaceholderIdentity>,
    live: &FileState,
    observed: &FileState,
    lookup_now: Result<Option<PlaceholderIdentity>, ()>,
    workspace: WorkspaceId,
    item_id: ItemId,
) -> Result<PlaceholderPolicy, CaptureFailure> {
    if live.identity.file_id != observed.identity.file_id
        || live.identity.volume_serial_number != observed.identity.volume_serial_number
        || live.size != observed.size
    {
        // The path was replaced or resized since the gate: re-observe instead
        // of capturing against a stale identity or a stale length. The
        // admission below is charged for `live.size`, so a growth must never
        // reach the coherent read — it would stage more bytes than the
        // reservation covers.
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }
    let boundary = gate_source(observed, lookup_now, workspace, item_id)?;
    if boundary != approved {
        // Same file, different verdict: plain/placeholder switched in place
        // or the inline record changed. Stale binding — re-observe, never
        // rebound to this work.
        return Err(CaptureFailure::Retry(FsError::IdentityChanged));
    }
    Ok(match approved {
        // The coherent read is bound to exactly the gate-approved
        // placeholder; nothing else may supply its bytes.
        Some(identity) => PlaceholderPolicy::RecaptureBound(identity),
        // An ordinary file stays ordinary: every reparse point is refused
        // before it is read.
        None => PlaceholderPolicy::Refuse,
    })
}

// ---------------------------------------------------------------------------
// Pending placeholder transition (before any capture byte is read)
// ---------------------------------------------------------------------------

/// The durable facts one capture reads from its pending publication intent:
/// the placeholder identity the intent **already stores** (never minted
/// fresh) and the observation generation it was created for — the CAS target
/// of the USN rebinding below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingPublication {
    identity: PlaceholderIdentity,
    observed_generation: u64,
}

/// What one capture must do to its source's placeholder state before any byte
/// is read. Decided purely from the ownership gate's verdict and the durable
/// pending publication, whose stored identity it adopts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingTransition {
    /// An already owned placeholder the capture accepted: mark it explicitly
    /// not-in-sync for the pending publication.
    MarkNotInSync {
        /// The durable observation generation this publication was created
        /// for.
        generation: u64,
    },
    /// A plain local file awaiting its first publication: convert it into a
    /// resident placeholder carrying exactly this identity, **not** marked
    /// in-sync — it stays dirty until the post-commit transition.
    Convert {
        identity: PlaceholderIdentity,
        generation: u64,
    },
}

impl PendingTransition {
    fn observed_generation(&self) -> u64 {
        match self {
            PendingTransition::MarkNotInSync { generation }
            | PendingTransition::Convert { generation, .. } => *generation,
        }
    }
}

/// What the pending placeholder transition did to the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingTransitionOutcome {
    /// Applied (or already in the desired state): the source is now a
    /// resident, not-in-sync placeholder; `usn` is the USN it landed at and
    /// must be rebound into the capture evidence/observation.
    Applied { usn: Option<i64> },
    /// The path is outside every registered sync root: ordinary content that
    /// can never become a placeholder, captured exactly as before.
    Ordinary,
}

/// The pending placeholder transition one capture needs, or `None` when the
/// source needs none (no pending publication for this item). Pure: the
/// ownership gate's verdict decides *which* transition runs, and the durable
/// intent's stored identity decides *under which identity* — never a fresh
/// one, so a retry or restart reuses it instead of minting a duplicate.
fn pending_transition(
    approved: Option<PlaceholderIdentity>,
    publication: Option<PendingPublication>,
) -> Option<PendingTransition> {
    let publication = publication?;
    Some(match approved {
        Some(_) => PendingTransition::MarkNotInSync {
            generation: publication.observed_generation,
        },
        None => PendingTransition::Convert {
            identity: publication.identity,
            generation: publication.observed_generation,
        },
    })
}

/// The pending publication behind one capture's operation, when its durable
/// intent publishes new content for exactly this item. Read back from the
/// stored intent on every attempt — the identity is the one that was
/// persisted at observation time, never regenerated here.
async fn pending_publication(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    operation: OperationId,
    workspace: WorkspaceId,
    item_id: ItemId,
) -> Result<Option<PendingPublication>, CaptureFailure> {
    let entry = state
        .outbox_entry(connection, operation)
        .await
        .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;
    let Some(entry) = entry else {
        // No durable intent (a setup preview capture or a direct capture):
        // no pending publication, therefore no placeholder transition.
        return Ok(None);
    };
    let Ok(intent) = crate::sync::outbox::parse_intent(&entry) else {
        return Ok(None);
    };
    if intent.item_id() != item_id {
        return Ok(None);
    }
    Ok(intent
        .pending_identity(workspace)
        .map(|identity| PendingPublication {
            identity,
            observed_generation: entry.observed_generation,
        }))
}

/// Applies the pending placeholder transition: the guarded CFAPI calls in
/// production, a deterministic double in the capture regressions.
fn apply_pending_transition(
    source: &Path,
    transition: &PendingTransition,
    observed: &FileState,
) -> Result<PendingTransitionOutcome, CaptureFailure> {
    if let Some(outcome) = seams::placeholder_transition(source, transition, observed) {
        return outcome;
    }
    native_placeholder_transition(source, transition, observed)
}

fn native_placeholder_transition(
    source: &Path,
    transition: &PendingTransition,
    observed: &FileState,
) -> Result<PendingTransitionOutcome, CaptureFailure> {
    // A path outside every registered sync root is ordinary content that can
    // never become a placeholder (setup previews and unmanaged folders live
    // here): it is captured exactly as before and left untouched.
    if !hfdrive_windows::cfapi::sync_root_registered_at_path(source).unwrap_or(false) {
        return Ok(PendingTransitionOutcome::Ordinary);
    }
    // Without a usable USN change journal the guarded transition below can
    // never prove the accepted observation: its strict-USN comparison would
    // fail forever and recapture the same file every pass. Refuse once as a
    // user-visible blocked condition instead.
    if observed.usn.is_none() {
        return Err(CaptureFailure::Blocked(
            "the volume has no usable USN change journal",
        ));
    }
    let result = match transition {
        PendingTransition::MarkNotInSync { .. } => {
            crate::sync::apply::mark_pending_not_in_sync(source, observed)
        }
        PendingTransition::Convert { identity, .. } => {
            crate::sync::apply::convert_pending_placeholder(source, identity, observed)
        }
    };
    match result {
        // A replaced or newer file refuses without changing bytes or state:
        // the capture refuses too and re-observes the file that is there.
        Ok(None) => Err(CaptureFailure::Retry(FsError::IdentityChanged)),
        Ok(Some(usn)) => Ok(PendingTransitionOutcome::Applied { usn: Some(usn) }),
        Err(reason) => Err(CaptureFailure::Blocked(reason)),
    }
}

/// Remember the provider's own placeholder transition in the durable
/// observation. The watcher classifies a not-in-sync file against this USN
/// cursor and would otherwise read our own stamp as a fresh local edit —
/// bumping a phantom generation that supersedes the in-sync marking at commit
/// and makes every publication guard stale. The write is generation-CAS'd
/// exactly like the post-commit one, so a genuinely newer edit's cursor is
/// never regressed: when one exists the rebind simply does not land and that
/// edit keeps its own publication.
async fn rebind_observation_usn(
    state: &AccountStore,
    connection: hfdrive_core::ids::ConnectionId,
    item_id: ItemId,
    generation: u64,
    usn: Option<i64>,
) -> Result<(), CaptureFailure> {
    let Some(Ok(usn)) = usn.map(u64::try_from) else {
        // No USN evidence on this volume: there is no cursor to rebind.
        return Ok(());
    };
    state
        .update_observed_usn(connection, item_id, generation, usn)
        .await
        .map_err(|error| CaptureFailure::Blocked(leak_state_error(&error)))?;
    Ok(())
}

fn leak_state_error(error: &hfdrive_state::StateError) -> &'static str {
    // State errors are structured and non-secret; the classification is all
    // the capture path needs.
    let _ = error;
    "durable state rejected the snapshot journal update"
}

/// Deterministic interleaving seams for the capture regressions. The hooks
/// are thread-local (the capture runs on the calling task's thread between
/// these calls, so parallel tests can never share a hook). Production code
/// calls the empty stubs and pays nothing.
#[cfg(test)]
pub(crate) mod seams {
    use super::CaptureFailure;
    use super::{FileState, PendingTransition, PendingTransitionOutcome};
    use std::cell::RefCell;
    use std::path::Path;

    type SnapshotHook = Box<dyn FnMut(&Path)>;
    type EvidenceHook = Box<dyn FnMut() -> Result<(), CaptureFailure>>;
    type PendingTransitionHook = Box<
        dyn FnMut(
            &Path,
            &PendingTransition,
            &FileState,
        ) -> Result<PendingTransitionOutcome, CaptureFailure>,
    >;

    thread_local! {
        static BEFORE_SNAPSHOT: RefCell<Option<SnapshotHook>> = RefCell::new(None);
        static RETAINED_SAMPLES: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
        static AFTER_EVIDENCE: RefCell<Option<EvidenceHook>> = const { RefCell::new(None) };
        static PENDING_TRANSITION: RefCell<Option<PendingTransitionHook>> =
            const { RefCell::new(None) };
    }

    pub(crate) fn after_capture_evidence() -> Result<(), CaptureFailure> {
        if let Some(mut hook) = AFTER_EVIDENCE.with(|slot| slot.borrow_mut().take()) {
            hook()
        } else {
            Ok(())
        }
    }

    pub(crate) fn install_after_capture_evidence(hook: EvidenceHook) {
        AFTER_EVIDENCE.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    /// Runs (and clears) the pre-capture hook: it observes the source after
    /// the initial observation and ownership/materialization gates and just
    /// **before** the coherent capture binds to that observation, so a test
    /// can replace the path inside that exact window.
    pub(crate) fn before_coherent_capture(source: &Path) {
        if let Some(mut hook) = BEFORE_SNAPSHOT.with(|slot| slot.borrow_mut().take()) {
            hook(source);
        }
    }

    /// Registers a one-shot hook for the next capture boundary.
    pub(crate) fn install_before_coherent_capture(hook: SnapshotHook) {
        BEFORE_SNAPSHOT.with(|slot| *slot.borrow_mut() = Some(hook));
    }

    /// Records the retained-occupancy value this capture sampled inside the
    /// serialized staging-admission section. A test reads the sequence to
    /// prove no capture samples occupancy before the previous capture's
    /// snapshot is `Ready` — the second sample sees the retained bytes, never
    /// a stale pre-capture zero.
    pub(crate) fn after_retained_sample(retained: u64) {
        RETAINED_SAMPLES.with(|samples| samples.borrow_mut().push(retained));
    }

    /// Drains the recorded sample sequence for the current test thread.
    pub(crate) fn take_retained_samples() -> Vec<u64> {
        RETAINED_SAMPLES.with(|samples| std::mem::take(&mut *samples.borrow_mut()))
    }

    /// Replaces the native pending placeholder transition with a
    /// deterministic double. The hook persists across capture attempts (so a
    /// retry/restart regression sees it twice) and observes the exact
    /// transition decision and the observation it is guarded against.
    pub(crate) fn placeholder_transition(
        source: &Path,
        transition: &PendingTransition,
        observed: &FileState,
    ) -> Option<Result<PendingTransitionOutcome, CaptureFailure>> {
        PENDING_TRANSITION.with(|slot| {
            slot.borrow_mut()
                .as_mut()
                .map(|hook| hook(source, transition, observed))
        })
    }

    /// Registers the pending-transition double for the current test thread.
    pub(crate) fn install_placeholder_transition(hook: PendingTransitionHook) {
        PENDING_TRANSITION.with(|slot| *slot.borrow_mut() = Some(hook));
    }
}

#[cfg(not(test))]
mod seams {
    use super::CaptureFailure;
    use super::{FileState, PendingTransition, PendingTransitionOutcome};
    use std::path::Path;

    #[inline]
    pub(super) fn before_coherent_capture(_source: &Path) {}

    #[inline]
    pub(super) fn after_retained_sample(_retained: u64) {}

    #[inline]
    pub(super) fn after_capture_evidence() -> Result<(), CaptureFailure> {
        Ok(())
    }

    /// Production never substitutes the pending placeholder transition: the
    /// native guarded CFAPI calls always run.
    #[inline]
    pub(super) fn placeholder_transition(
        _source: &Path,
        _transition: &PendingTransition,
        _observed: &FileState,
    ) -> Option<Result<PendingTransitionOutcome, CaptureFailure>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_windows::filesystem::volume::FileIdentity;

    /// A free-space probe that records every path it is asked about, proving
    /// staging admission asks the staging volume and never the sync root.
    struct Probe {
        available: Option<u64>,
        asked: std::sync::Mutex<Vec<PathBuf>>,
    }

    impl crate::scheduler::FreeSpaceProbe for Probe {
        fn available_bytes(&self, staging_path: &Path) -> Option<u64> {
            self.asked.lock().unwrap().push(staging_path.to_path_buf());
            self.available
        }
    }

    /// The reconstruction counts only live captures: `Capturing`/`Ready` rows
    /// by their recorded size, an unmeasured `Capturing` row by its staged
    /// file's current length, and never a `Consumed`/`Released` row.
    #[test]
    fn retained_occupancy_counts_only_live_snapshots() {
        let record = |status: hfdrive_state::SnapshotStatus, size: Option<u64>, path: &str| {
            hfdrive_state::SnapshotRecord {
                connection_id: hfdrive_core::ids::ConnectionId::new(),
                snapshot_id: SnapshotId::new(),
                path: PathBuf::from(path),
                size,
                sha256: None,
                status,
                operation_id: None,
            }
        };
        let retained = retained_snapshot_bytes(&[
            record(
                hfdrive_state::SnapshotStatus::Capturing,
                None,
                "staging\\no-size-yet.snap",
            ),
            record(
                hfdrive_state::SnapshotStatus::Ready,
                Some(6),
                "staging\\six.snap",
            ),
            record(
                hfdrive_state::SnapshotStatus::Capturing,
                Some(3),
                "staging\\three.snap",
            ),
            // Completed/retired snapshots never count.
            record(
                hfdrive_state::SnapshotStatus::Consumed,
                Some(100),
                "staging\\retired.snap",
            ),
            record(
                hfdrive_state::SnapshotStatus::Released,
                Some(100),
                "staging\\retired.snap",
            ),
        ]);
        assert_eq!(
            retained, 9,
            "a row with no recorded size contributes nothing here"
        );

        // An unmeasured capture counts its staged file's current length.
        let staging = tempfile::tempdir().unwrap();
        let staged = staging.path().join("open.snap");
        std::fs::write(&staged, b"12345").unwrap();
        let retained = retained_snapshot_bytes(&[record(
            hfdrive_state::SnapshotStatus::Capturing,
            None,
            staged.to_str().unwrap(),
        )]);
        assert_eq!(retained, 5);
    }

    /// G11's acceptance: with a 10-byte staging budget, one retained 6-byte
    /// `Ready` snapshot blocks a second 6-byte capture — before **and** after
    /// reopening state — and the refusal never reclaims the pending snapshot.
    /// Free space is asked of the staging volume (never the sync root), and
    /// retired (`Consumed`/`Released`) snapshots do not count.
    #[tokio::test]
    async fn a_retained_ready_snapshot_blocks_a_new_capture_before_and_after_reopen() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let staging = fixture.directory.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        // One pending `Ready` snapshot whose 6 staged bytes are still needed.
        let retained_id = SnapshotId::new();
        let retained_path = staging.join(format!("{retained_id}.snap"));
        std::fs::write(&retained_path, b"retain").unwrap();
        fixture
            .account
            .begin_snapshot(fixture.connection, retained_id, retained_path.clone())
            .await
            .unwrap();
        fixture
            .account
            .complete_snapshot(
                fixture.connection,
                retained_id,
                6,
                hfdrive_core::storage::Sha256Digest::of(b"retain"),
            )
            .await
            .unwrap();
        // A retired capture: its bytes never block admission again.
        let retired_id = SnapshotId::new();
        fixture
            .account
            .begin_snapshot(
                fixture.connection,
                retired_id,
                staging.join(format!("{retired_id}.snap")),
            )
            .await
            .unwrap();
        fixture
            .account
            .complete_snapshot(
                fixture.connection,
                retired_id,
                100,
                hfdrive_core::storage::Sha256Digest::of(b"retired"),
            )
            .await
            .unwrap();
        fixture
            .account
            .retire_snapshot_consumed(fixture.connection, retired_id)
            .await
            .unwrap();

        let source = fixture.root.join("six.bin");
        std::fs::write(&source, b"123456").unwrap();
        let cancel = CancellationToken::new();
        let probe = std::sync::Arc::new(Probe {
            available: Some(200),
            asked: std::sync::Mutex::new(Vec::new()),
        });
        let blocking = |budget| {
            let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
                staging_admission_bytes: budget,
                minimum_free_bytes: 100,
                ..crate::scheduler::SchedulerConfig::default()
            });
            scheduler.set_free_space_probe(Some(probe.clone()));
            scheduler
        };

        // Before reopen: 6 new bytes behind the retained 6 need 12 of 10.
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace: fixture.workspace,
        };
        let error = match capture_local_change(
            &fixture.account,
            &blocking(10),
            *request.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("the retained 6-byte snapshot blocks a second 6-byte capture"),
            Err(error) => error,
        };
        // 6 retained + 6 new = 12 > the 10-byte budget: refused outright, and
        // the refusal never reclaims the pending snapshot to make room.
        assert_eq!(error.error_code(), "reservation_too_large", "got {error:?}");
        assert!(matches!(error, CaptureFailure::Admission { .. }));
        // Free space was asked of the staging volume — the staged file's
        // directory — and never of the sync root.
        assert_eq!(*probe.asked.lock().unwrap(), vec![staging.clone()]);
        // The refusal keeps the pending snapshot: same row, same staged bytes.
        let row = fixture
            .account
            .snapshot(fixture.connection, retained_id)
            .await
            .unwrap()
            .expect("the retained snapshot is still journaled");
        assert_eq!(row.status, hfdrive_state::SnapshotStatus::Ready);
        assert_eq!(row.size, Some(6));
        assert_eq!(std::fs::read(&retained_path).unwrap(), b"retain");
        // The refused capture journaled nothing and staged nothing.
        assert!(
            fixture
                .account
                .snapshot(fixture.connection, request.snapshot_id)
                .await
                .unwrap()
                .is_none()
        );

        // After reopen: a fresh scheduler holds no transient reservation, so
        // only the durable state rows can be blocking — and they still do.
        fixture.state.close().await.unwrap();
        let reopened = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        let account = reopened
            .open_account(hfdrive_core::ids::AccountKey::from_subject(
                "https://huggingface.co",
                "sync-fixture",
            ))
            .await
            .unwrap();
        let retry = CaptureRequest {
            snapshot_id: SnapshotId::new(),
            operation_id: OperationId::new(),
            ..request
        };
        let error = match capture_local_change(
            &account,
            &blocking(10),
            *retry.workspace.as_uuid(),
            &retry,
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("the durable occupancy still blocks after reopen"),
            Err(error) => error,
        };
        assert!(
            matches!(error, CaptureFailure::Admission { .. }),
            "admission refused the capture after reopen, got {error:?}"
        );

        // Retiring the retained capture frees exactly its occupancy: the same
        // 6-byte capture now fits the 10-byte budget (6 + 0 ≤ 10). Nothing was
        // reclaimed to make that happen — retirement is the consumer's proof.
        account
            .retire_snapshot_consumed(fixture.connection, retained_id)
            .await
            .unwrap();
        let captured = capture_local_change(
            &account,
            &blocking(10),
            *retry.workspace.as_uuid(),
            &retry,
            &cancel,
        )
        .await
        .expect("the capture fits once the retired snapshot no longer counts");
        assert_eq!(captured.staged.size, 6);
        assert_eq!(
            std::fs::read(&captured.staged.staged_path).unwrap(),
            b"123456"
        );
        reopened.close().await.unwrap();
    }

    /// Registers a second independent connection on the fixture account, so
    /// two connections can race for the one provider-wide staging budget.
    async fn second_connection(
        fixture: &crate::sync::test_support::TestConnection,
    ) -> (hfdrive_core::ids::ConnectionId, WorkspaceId) {
        use hfdrive_core::ids::AccountKey;
        use hfdrive_core::storage::{
            BucketBinding, BucketId, BucketName, DriveBinding, Namespace, OwnerId, OwnerKind,
            RemotePrefix,
        };
        use hfdrive_state::{ConnectionMode, SetupDraft};

        let account_key = AccountKey::from_subject("https://huggingface.co", "sync-fixture");
        let workspace = WorkspaceId::new();
        let setup = fixture
            .state
            .reserve_setup(SetupDraft {
                operation_id: OperationId::new(),
                account_key,
                binding: DriveBinding {
                    account_key,
                    workspace_id: workspace,
                    bucket: BucketBinding {
                        bucket_id: BucketId::new("test-bucket-b".to_owned()).unwrap(),
                        bucket_name: BucketName::new("test-bucket-b".to_owned()).unwrap(),
                        owner_id: OwnerId::new("test-owner-b".to_owned()).unwrap(),
                        owner_kind: OwnerKind::Personal,
                        owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
                    },
                    prefix: RemotePrefix::workspace(),
                },
                initialize: false,
            })
            .await
            .unwrap();
        fixture
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({ "root_item_id": ItemId::new().to_string() }),
                fixture.directory.path().join("drive-b"),
                ConnectionMode::Writable,
            )
            .await
            .unwrap();
        fixture.state.finalize_setup(setup.setup_id).await.unwrap();
        (setup.connection_id, workspace)
    }

    /// The interleaving regression: two connections each attempt a 6-byte
    /// capture against one 10-byte staging budget. Retained-occupancy sampling
    /// and admission are **one serialized critical section through capture
    /// completion**, so exactly one capture becomes `Ready`; the other is
    /// refused and can never admit using a stale pre-capture zero occupancy
    /// (its sample would be 0 and 6 + 0 would fit). Pending snapshots are
    /// never reclaimed: the refused capture leaves the winner's `Ready` row
    /// and staged bytes untouched.
    #[tokio::test]
    async fn concurrent_captures_serialize_occupancy_sampling_until_ready() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let (other, other_workspace) = second_connection(&fixture).await;
        let staging = fixture.directory.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        let source_a = fixture.root.join("a.bin");
        std::fs::write(&source_a, b"AAAAAA").unwrap();
        let source_b = fixture.root.join("b.bin");
        std::fs::write(&source_b, b"BBBBBB").unwrap();

        // One provider-wide budget shared by both connections' captures.
        let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 10,
            minimum_free_bytes: 0,
            ..crate::scheduler::SchedulerConfig::default()
        });
        let cancel = CancellationToken::new();
        let request = |connection: hfdrive_core::ids::ConnectionId,
                       workspace: WorkspaceId,
                       source: &Path|
         -> CaptureRequest {
            CaptureRequest {
                connection_id: connection,
                source: source.to_path_buf(),
                staging_dir: staging.clone(),
                item_id: ItemId::new(),
                operation_id: OperationId::new(),
                snapshot_id: SnapshotId::new(),
                upload_id: hfdrive_core::ids::UploadId::new(),
                expected: None,
                workspace,
            }
        };
        let request_a = request(fixture.connection, fixture.workspace, &source_a);
        let request_b = request(other, other_workspace, &source_b);

        // Both captures attempt concurrently against the same account state
        // and scheduler; the admission section orders them.
        let (result_a, result_b) = tokio::join!(
            capture_local_change(
                &fixture.account,
                &scheduler,
                *request_a.workspace.as_uuid(),
                &request_a,
                &cancel,
            ),
            capture_local_change(
                &fixture.account,
                &scheduler,
                *request_b.workspace.as_uuid(),
                &request_b,
                &cancel,
            ),
        );
        let (winner, loser) = match (result_a, result_b) {
            (Ok(captured), Err(error)) => (
                (request_a, fixture.connection, source_a, captured),
                (request_b, other, error),
            ),
            (Err(error), Ok(captured)) => (
                (request_b, other, source_b, captured),
                (request_a, fixture.connection, error),
            ),
            (Ok(_), Ok(_)) => panic!("both 6-byte captures admitted against a 10-byte budget"),
            (Err(first), Err(second)) => {
                panic!("neither capture completed: {first:?}; {second:?}")
            }
        };
        let (win_request, win_connection, win_source, captured) = winner;
        let (lose_request, lose_connection, error) = loser;

        // Exactly one capture became `Ready` with its own bytes staged.
        assert_eq!(captured.staged.size, 6);
        assert_eq!(
            std::fs::read(&captured.staged.staged_path).unwrap(),
            std::fs::read(&win_source).unwrap()
        );

        // The other capture is refused: 6 new bytes behind the retained 6 do
        // not fit the 10-byte budget. Its intent stays queued; nothing is
        // reclaimed to make room for it.
        assert!(
            matches!(error, CaptureFailure::Admission { .. }),
            "got {error:?}"
        );
        assert_eq!(
            error.error_code(),
            "reservation_too_large",
            "the refused capture cannot fit behind the retained snapshot"
        );

        // The decisive evidence: occupancy sampling is serialized through
        // capture completion. The losing capture sampled exactly the winner's
        // retained 6 bytes — possible only after the winner's snapshot was
        // `Ready` — never a stale pre-capture zero (a zero would have let it
        // admit: 6 + 0 ≤ 10).
        assert_eq!(
            seams::take_retained_samples(),
            vec![0, 6],
            "the second sample must see the first snapshot's retained bytes"
        );

        // The refused capture journaled nothing and staged nothing.
        assert!(
            fixture
                .account
                .snapshot(lose_connection, lose_request.snapshot_id)
                .await
                .unwrap()
                .is_none()
        );

        // Pending snapshots are never reclaimed: the winner's `Ready` row and
        // staged bytes survive the refusal untouched.
        let row = fixture
            .account
            .snapshot(win_connection, win_request.snapshot_id)
            .await
            .unwrap()
            .expect("the winner's snapshot is journaled");
        assert_eq!(row.status, hfdrive_state::SnapshotStatus::Ready);
        assert_eq!(row.size, Some(6));
        assert_eq!(
            std::fs::read(&row.path).unwrap(),
            std::fs::read(&win_source).unwrap(),
            "the refused capture never reclaims or overwrites the staged snapshot"
        );
        fixture.state.close().await.unwrap();
    }

    fn plain_state() -> FileState {
        FileState {
            identity: FileIdentity {
                volume_serial_number: 1,
                file_id: [7; 16],
                link_count: 1,
                attributes: 0x20,
                reparse_tag: 0,
            },
            size: 8,
            last_write_time_100ns: 5,
            usn: Some(3),
        }
    }

    #[test]
    fn plain_files_pass_the_gate_without_a_placeholder_identity() {
        let approved = gate_source(&plain_state(), Err(()), WorkspaceId::new(), ItemId::new())
            .expect("a plain file is never identity-gated");
        assert_eq!(approved, None);
    }

    #[test]
    fn foreign_reparse_points_and_unreadable_identities_are_rejected() {
        let workspace = WorkspaceId::new();
        let mut foreign = plain_state();
        foreign.identity.attributes |= 0x400; // FILE_ATTRIBUTE_REPARSE_POINT
        // A foreign link (junction/symlink/other provider's placeholder):
        // the lookup finds no HFDR record. Blocked, never uploaded.
        let result = gate_source(&foreign, Ok(None), workspace, ItemId::new());
        assert!(
            matches!(result, Err(CaptureFailure::Blocked(_))),
            "foreign links are rejected at the gate"
        );
        // An unreadable/corrupt identity is blocked the same way.
        let result = gate_source(&foreign, Err(()), workspace, ItemId::new());
        assert!(matches!(result, Err(CaptureFailure::Blocked(_))));
    }

    #[test]
    fn owned_placeholders_recapture_only_for_the_bound_item_and_workspace() {
        let workspace = WorkspaceId::new();
        let item = ItemId::new();
        let mut placeholder_state = plain_state();
        placeholder_state.identity.attributes |= 0x400;
        let identity =
            PlaceholderIdentity::file(workspace, item, hfdrive_core::ids::VersionId::new());

        // The bound item: approved for in-place recapture.
        let approved =
            gate_source(&placeholder_state, Ok(Some(identity)), workspace, item).expect("bound");
        assert_eq!(approved, Some(identity));

        // A placeholder of a different item: stale intent, re-observe. Never
        // rebound to this work.
        let result = gate_source(
            &placeholder_state,
            Ok(Some(identity)),
            workspace,
            ItemId::new(),
        );
        assert!(matches!(
            result,
            Err(CaptureFailure::Retry(FsError::IdentityChanged))
        ));

        // A record from another workspace is never re-bound either.
        let result = gate_source(
            &placeholder_state,
            Ok(Some(identity)),
            WorkspaceId::new(),
            item,
        );
        assert!(matches!(
            result,
            Err(CaptureFailure::Retry(FsError::IdentityChanged))
        ));
    }

    #[test]
    fn efs_and_multiply_linked_sources_are_refused() {
        let workspace = WorkspaceId::new();
        let item = ItemId::new();
        let mut encrypted = plain_state();
        encrypted.identity.attributes |= 0x4000; // FILE_ATTRIBUTE_ENCRYPTED
        let result = gate_source(&encrypted, Err(()), workspace, item);
        assert!(matches!(result, Err(CaptureFailure::Blocked(_))));
        let mut linked = plain_state();
        linked.identity.link_count = 2;
        let result = gate_source(&linked, Err(()), workspace, item);
        assert!(matches!(result, Err(CaptureFailure::Blocked(_))));
    }

    /// The capture boundary binds the coherent read to the gate's observation
    /// and the exact approved placeholder identity. A substituted plain target
    /// or another item's placeholder is drift, refused before payload use even
    /// when `expected` is `None`; a foreign link is refused at the gate; an
    /// ordinary-file capture never adopts a placeholder at the reopen.
    #[test]
    fn the_capture_boundary_binds_to_the_gate_observation_and_identity() {
        let workspace = WorkspaceId::new();
        let item = ItemId::new();
        let identity =
            PlaceholderIdentity::file(workspace, item, hfdrive_core::ids::VersionId::new());
        let mut placeholder = plain_state();
        placeholder.identity.attributes |= 0x400; // FILE_ATTRIBUTE_REPARSE_POINT

        // The gate approved this placeholder and the boundary still observes
        // it: the coherent read is bound to exactly that identity.
        let policy = bind_capture_source(
            Some(identity),
            &placeholder,
            &placeholder,
            Ok(Some(identity)),
            workspace,
            item,
        )
        .expect("the bound placeholder keeps its identity");
        assert_eq!(policy, PlaceholderPolicy::RecaptureBound(identity));

        // A substituted plain target at the boundary is drift: refused before
        // any payload byte is read or staged, even though a plain file
        // "looks capturable" and no intent-time expectation exists.
        let result = bind_capture_source(
            Some(identity),
            &placeholder,
            &plain_state(),
            Ok(None),
            workspace,
            item,
        );
        assert!(matches!(
            result,
            Err(CaptureFailure::Retry(FsError::IdentityChanged))
        ));

        // A placeholder of another item is drift as well — never rebound.
        let other = PlaceholderIdentity::file(
            workspace,
            ItemId::new(),
            hfdrive_core::ids::VersionId::new(),
        );
        let result = bind_capture_source(
            Some(identity),
            &placeholder,
            &placeholder,
            Ok(Some(other)),
            workspace,
            item,
        );
        assert!(matches!(
            result,
            Err(CaptureFailure::Retry(FsError::IdentityChanged))
        ));

        // A foreign link appearing at the boundary after a plain gate is
        // refused at the ownership gate itself, never followed.
        let mut foreign = plain_state();
        foreign.identity.attributes |= 0x400;
        let result = bind_capture_source(None, &plain_state(), &foreign, Ok(None), workspace, item);
        assert!(matches!(result, Err(CaptureFailure::Blocked(_))));

        // An ordinary file capture refuses every reparse point at the reopen
        // too: a link substituted after this boundary fails before payload use.
        let policy = bind_capture_source(
            None,
            &plain_state(),
            &plain_state(),
            Ok(None),
            workspace,
            item,
        )
        .expect("plain binding");
        // A source that merely **grew** at the boundary — same file, same
        // volume, different length — is drift too: the reservation covers the
        // gate's length, so the grown bytes are never captured.
        let grown = FileState {
            size: 12,
            ..placeholder.clone()
        };
        let result = bind_capture_source(
            Some(identity),
            &placeholder,
            &grown,
            Ok(Some(identity)),
            workspace,
            item,
        );
        assert!(
            matches!(result, Err(CaptureFailure::Retry(FsError::IdentityChanged))),
            "a growth at the capture boundary is never bound to the gate's reservation"
        );
        let shrunk = FileState {
            size: 4,
            ..placeholder.clone()
        };
        let result = bind_capture_source(
            Some(identity),
            &placeholder,
            &shrunk,
            Ok(Some(identity)),
            workspace,
            item,
        );
        assert!(
            matches!(result, Err(CaptureFailure::Retry(FsError::IdentityChanged))),
            "any size change at the capture boundary is drift"
        );
        assert_eq!(policy, PlaceholderPolicy::Refuse);
    }

    /// The P2-R3 regression: a source that **grows after admission** is never
    /// captured. The staging reservation is charged for the length observed at
    /// the initial gate (`live.size`), so any size change at the capture
    /// boundary — here 6 -> 12 bytes behind a 10-byte budget — is
    /// [`FsError::IdentityChanged`]/[`CaptureFailure::Retry`] before the
    /// coherent read opens. The capture can therefore never stage more bytes
    /// than its reservation covers, and no snapshot becomes `Ready`.
    #[tokio::test]
    async fn a_source_that_grows_after_admission_is_never_captured() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let source = fixture.root.join("growing.bin");
        std::fs::write(&source, b"AAAAAA").unwrap();
        let staging = fixture.directory.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();

        // The reservation is admitted for the 6 bytes observed at the gate;
        // the 10-byte budget could never also hold the 12 bytes the file
        // grows to (6 retained + 12 = 18).
        let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 10,
            minimum_free_bytes: 0,
            ..crate::scheduler::SchedulerConfig::default()
        });
        let cancel = CancellationToken::new();
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            // No intent-time expectation: exactly the caller that would
            // otherwise accept the grown file's bytes.
            expected: None,
            workspace: fixture.workspace,
        };

        // The **same** file grows in the window between the initial live
        // observation and the capture-boundary observation: file identity and
        // volume are unchanged, only the length differs.
        seams::install_before_coherent_capture(Box::new(move |path| {
            std::fs::write(path, b"AAAAAAAAAAAA").expect("grow the source in place");
        }));

        let error = match capture_local_change(
            &fixture.account,
            &scheduler,
            *request.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("a source that grew past its reservation is never captured"),
            Err(error) => error,
        };
        assert!(
            matches!(error, CaptureFailure::Retry(FsError::IdentityChanged)),
            "growth must surface as IdentityChanged/Retry, got {error:?}"
        );

        // No snapshot bytes were accepted: nothing was staged, and the durable
        // capture row is still an incomplete `Capturing` entry, not `Ready`.
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "no staged bytes exist for the grown source"
        );
        let record = fixture
            .account
            .snapshot(fixture.connection, request.snapshot_id)
            .await
            .unwrap()
            .expect("the capture intent row is journaled");
        assert_eq!(record.status, hfdrive_state::SnapshotStatus::Capturing);
        assert_eq!(record.size, None);
        assert_eq!(record.sha256, None);

        // Control: the same grown source is capturable once it is the observed
        // state at the gate. This is a separate scheduler whose budget covers
        // all 12 bytes — the regression above is proved under the 10-byte
        // budget that cannot hold them, and this control only proves the
        // refusal was the boundary binding, not an unrelated capture failure.
        let roomy = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            staging_admission_bytes: 64,
            minimum_free_bytes: 0,
            ..crate::scheduler::SchedulerConfig::default()
        });
        let control = CaptureRequest {
            snapshot_id: SnapshotId::new(),
            operation_id: OperationId::new(),
            ..request
        };
        let captured = capture_local_change(
            &fixture.account,
            &roomy,
            *control.workspace.as_uuid(),
            &control,
            &cancel,
        )
        .await
        .expect("the grown file is capturable once it is the observed state");
        assert_eq!(captured.staged.size, 12);
        assert_eq!(
            std::fs::read(&captured.staged.staged_path).unwrap(),
            b"AAAAAAAAAAAA"
        );
        fixture.state.close().await.unwrap();
    }

    /// The regression: the coherent capture is bound to the observation taken
    /// at capture entry, never to `expected: None`'s "accept anything". A
    /// plain ordinary-file replacement made in the window between those two
    /// boundaries must come back as [`CaptureFailure::Retry`] /
    /// [`FsError::IdentityChanged`] with no accepted snapshot bytes, even
    /// when the replacement carries the original length and timestamp. The
    /// refusal surfaces at the boundary binding (step 3b), before the coherent
    /// read opens, so the replacement's bytes are never read into the staged
    /// file at all.
    #[tokio::test]
    async fn a_plain_replacement_before_the_coherent_capture_is_never_accepted() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let source = fixture.root.join("replaced.bin");
        std::fs::write(&source, b"AAAAAAAA").unwrap();
        let staging = fixture.directory.path().join("staging");

        // The replacement is as deceptive as a path replacement can be: the
        // same path and length, and the original modification time restored.
        let modified = std::fs::metadata(&source).unwrap().modified().unwrap();
        let replacement = fixture.root.join("replacement.bin");
        std::fs::write(&replacement, b"BBBBBBBB").unwrap();
        let original_state = query_file_state(&source).expect("initial observation");
        let replacement_state = query_file_state(&replacement).expect("replacement observation");
        assert_eq!(original_state.size, replacement_state.size, "same length");
        assert_ne!(
            original_state.identity.file_id, replacement_state.identity.file_id,
            "the replacement is a different file"
        );

        seams::install_before_coherent_capture(Box::new(move |path| {
            std::fs::rename(&replacement, path).expect("replace the path");
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("open replacement");
            file.set_times(std::fs::FileTimes::new().set_modified(modified))
                .expect("restore the original timestamp");
        }));

        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            // No intent-time generation: exactly the caller that would
            // previously accept any later plain replacement.
            expected: None,
            workspace: fixture.workspace,
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let error = match capture_local_change(
            &fixture.account,
            &scheduler,
            *request.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        {
            Ok(_) => {
                panic!("a plain replacement between observation and capture is never accepted")
            }
            Err(error) => error,
        };
        assert!(
            matches!(error, CaptureFailure::Retry(FsError::IdentityChanged)),
            "the replacement must surface as IdentityChanged/Retry, got {error:?}"
        );
        // No snapshot bytes were accepted: nothing was staged and the durable
        // capture row is still an incomplete Capturing entry, not a Ready one.
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "no staged bytes exist for the refused replacement"
        );
        let record = fixture
            .account
            .snapshot(fixture.connection, request.snapshot_id)
            .await
            .unwrap()
            .expect("the capture intent row is journaled");
        assert_eq!(record.status, hfdrive_state::SnapshotStatus::Capturing);
        assert_eq!(record.size, None);
        assert_eq!(record.sha256, None);

        // Control: the same source captured without the interleaving is
        // accepted — the entry observation is the file's own current state and
        // the coherent read matches it. The refusal above is therefore the
        // observation binding, not an unrelated capture failure.
        let control = CaptureRequest {
            snapshot_id: SnapshotId::new(),
            operation_id: OperationId::new(),
            ..request
        };
        let captured = capture_local_change(
            &fixture.account,
            &scheduler,
            *control.workspace.as_uuid(),
            &control,
            &cancel,
        )
        .await
        .expect("the replacement itself is capturable once it is the observed state");
        assert_eq!(
            std::fs::read(&captured.staged.staged_path).unwrap(),
            b"BBBBBBBB"
        );
        fixture.state.close().await.unwrap();
    }

    /// Retryable writer failures reuse their unproven registration instead of
    /// accumulating ambiguous Capturing rows. Independent capture work stays
    /// runnable while the writer is held, and the released writer's original
    /// operation then completes on that same registration.
    #[tokio::test]
    async fn repeated_sharing_failures_reuse_one_unproven_capture_registration() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let source = fixture.root.join("busy.bin");
        let bytes = b"busy bytes";
        std::fs::write(&source, bytes).unwrap();
        let staging = fixture.directory.path().join("staging");
        let operation = OperationId::new();
        let snapshot = SnapshotId::new();
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source,
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: operation,
            snapshot_id: snapshot,
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace: fixture.workspace,
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let holder = std::fs::OpenOptions::new()
            .write(true)
            .open(&request.source)
            .unwrap();
        for _ in 0..2 {
            assert!(matches!(
                capture_local_change_journaled(
                    &fixture.account,
                    &scheduler,
                    *fixture.workspace.as_uuid(),
                    &request,
                    &cancel,
                )
                .await,
                Err(CaptureFailure::Retry(FsError::SharingViolation))
            ));
        }
        let snapshots = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(
            snapshots
                .iter()
                .filter(|row| row.operation_id == Some(operation))
                .count(),
            1,
            "two failures retain one reusable registration, not two ambiguous rows"
        );
        assert_eq!(
            snapshots[0].status,
            hfdrive_state::SnapshotStatus::Capturing
        );

        let unrelated = CaptureRequest {
            connection_id: fixture.connection,
            source: fixture.root.join("unrelated.bin"),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace: fixture.workspace,
        };
        std::fs::write(&unrelated.source, b"unrelated").unwrap();
        let unrelated = capture_local_change(
            &fixture.account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &unrelated,
            &cancel,
        )
        .await
        .expect("an unrelated capture proceeds while the first source is busy");
        assert_eq!(unrelated.staged.size, 9);

        drop(holder);
        let captured = capture_local_change_journaled(
            &fixture.account,
            &scheduler,
            *fixture.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        .expect("the original operation captures after the writer releases");
        assert_eq!(captured.staged.snapshot_id, snapshot);
        assert_eq!(
            captured.staged.sha256,
            hfdrive_core::storage::Sha256Digest::of(bytes)
        );
        assert_eq!(std::fs::read(captured.staged.staged_path).unwrap(), bytes);
        let rows = fixture
            .account
            .list_snapshots(fixture.connection)
            .await
            .unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| row.operation_id == Some(operation))
                .count(),
            1
        );
        fixture.state.close().await.unwrap();
    }

    /// The regression: a link at the source path is never read or staged. The
    /// ownership gate refuses the foreign reparse point before the payload
    /// boundary, so the foreign target's bytes are never accepted as this
    /// item's content — even with no intent-time expectation. Nothing is
    /// journaled: the refusal precedes the capture intent entirely.
    #[tokio::test]
    async fn a_final_link_at_the_source_path_is_refused_before_any_payload_use() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let foreign = fixture.root.join("foreign");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::write(foreign.join("foreign.bin"), b"FOREIGN BYTES").unwrap();
        // A junction at the source path itself: the request names the link,
        // never the location its target lives at.
        let source = fixture.root.join("linked.bin");
        let created = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&source)
            .arg(&foreign)
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "failed to create isolated junction"
        );

        let staging = fixture.directory.path().join("staging");
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            // No intent-time generation: exactly the caller that would
            // previously accept anything present at the path.
            expected: None,
            workspace: fixture.workspace,
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let error = match capture_local_change(
            &fixture.account,
            &scheduler,
            *request.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("a link at the source path is never captured"),
            Err(error) => error,
        };
        assert!(
            matches!(error, CaptureFailure::Blocked(_)),
            "the final link is refused at the ownership gate, got {error:?}"
        );
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "no staged bytes exist for the refused link"
        );
        assert_eq!(
            std::fs::read(foreign.join("foreign.bin")).unwrap(),
            b"FOREIGN BYTES",
            "the foreign target is never touched or copied"
        );
        assert!(
            fixture
                .account
                .snapshot(fixture.connection, request.snapshot_id)
                .await
                .unwrap()
                .is_none(),
            "no capture intent is journaled past the ownership gate"
        );
        fixture.state.close().await.unwrap();
    }

    /// The regression: an ancestor junction redirect never supplies foreign
    /// bytes. The requested path names this connection's item, but the handle
    /// a naive open resolves through the junction to a different location; the
    /// capture's handle-bound path verification refuses that handle before any
    /// payload byte is read or staged. The error class belongs to that
    /// verification; what this regression pins is that the foreign bytes are
    /// never accepted and no snapshot becomes ready.
    #[tokio::test]
    async fn an_ancestor_junction_redirect_never_supplies_foreign_bytes() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let foreign = fixture.root.join("elsewhere");
        std::fs::create_dir(&foreign).unwrap();
        std::fs::write(foreign.join("child.bin"), b"FOREIGN BYTES").unwrap();
        let link = fixture.root.join("linked-dir");
        let created = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&link)
            .arg(&foreign)
            .output()
            .unwrap();
        assert!(
            created.status.success(),
            "failed to create isolated junction"
        );
        // The final component is a plain file; only its ancestor is the link,
        // so the metadata pre-check sees ordinary content and the refused
        // handle's own final path is the only evidence of the redirection.
        let source = link.join("child.bin");

        let staging = fixture.directory.path().join("staging");
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: ItemId::new(),
            operation_id: OperationId::new(),
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace: fixture.workspace,
        };
        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let result = capture_local_change(
            &fixture.account,
            &scheduler,
            *request.workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await;
        assert!(
            result.is_err(),
            "the redirected handle never supplies the foreign bytes as a snapshot"
        );
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "no foreign bytes were staged"
        );
        // The capture intent is journaled but never completes with the
        // redirected content.
        let record = fixture
            .account
            .snapshot(fixture.connection, request.snapshot_id)
            .await
            .unwrap()
            .expect("the capture intent row is journaled");
        assert_eq!(record.status, hfdrive_state::SnapshotStatus::Capturing);
        assert_eq!(record.size, None);
        assert_eq!(record.sha256, None);
        fixture.state.close().await.unwrap();
    }

    /// The durable first-publication intent one capture publishes: a Create
    /// with content, bound to its item and its observed generation.
    async fn pending_create(
        fixture: &crate::sync::test_support::TestConnection,
        name: &str,
        bytes: usize,
    ) -> (ItemId, OperationId, hfdrive_core::ids::VersionId) {
        use crate::sync::outbox::{IntentKind, PendingContent, SyncIntent, intent_entry};
        let item = ItemId::new();
        let operation = OperationId::new();
        let version = hfdrive_core::ids::VersionId::new();
        let upload = hfdrive_core::ids::UploadId::new();
        let intent = SyncIntent::Create {
            item_id: *item.as_uuid(),
            parent_id: *fixture.root_item.as_uuid(),
            name: name.to_owned(),
            kind: IntentKind::File,
            content: Some(PendingContent {
                upload_id: *upload.as_uuid(),
                version_id: *version.as_uuid(),
                modified_at: "2026-12-07T00:00:00Z".to_owned(),
            }),
        };
        let entry = intent_entry(
            fixture.connection,
            operation,
            Some(item),
            None,
            None,
            1,
            &intent,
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
            metadata_json: serde_json::json!({ "size": bytes }),
        };
        fixture
            .account
            .record_observed_work(Some(row), entry, None)
            .await
            .unwrap();
        (item, operation, version)
    }

    /// The pending transition is decided purely: an owned placeholder the
    /// capture accepted is marked explicitly not-in-sync, a plain local file
    /// awaiting its first publication is converted under the identity the
    /// durable intent **already stores**, and a source with no pending
    /// publication gets no transition at all.
    #[test]
    fn pending_transitions_follow_the_accepted_source_and_the_stored_identity() {
        let workspace = WorkspaceId::new();
        let item = ItemId::new();
        let version = hfdrive_core::ids::VersionId::new();
        let identity = PlaceholderIdentity::file(workspace, item, version);
        let publication = PendingPublication {
            identity,
            observed_generation: 4,
        };

        assert_eq!(
            pending_transition(Some(identity), Some(publication)),
            Some(PendingTransition::MarkNotInSync { generation: 4 })
        );
        assert_eq!(
            pending_transition(None, Some(publication)),
            Some(PendingTransition::Convert {
                identity,
                generation: 4
            })
        );
        assert_eq!(pending_transition(Some(identity), None), None);
        assert_eq!(pending_transition(None, None), None);
    }

    /// The pending placeholder transition runs after the durable capture
    /// registration and the staging admission and before any byte is read or
    /// staged: a refused transition (a replaced or newer file) stops the
    /// capture right there. The registration is journaled and nothing else —
    /// no staged bytes, no source mutation.
    #[tokio::test]
    async fn a_refused_pending_transition_stops_the_capture_before_any_staging() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let staging = fixture.directory.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let source = fixture.root.join("pending.txt");
        std::fs::write(&source, b"pending bytes").unwrap();
        let (item, operation, version) = pending_create(&fixture, "pending.txt", 13).await;
        let workspace = fixture.workspace;

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        seams::install_placeholder_transition(Box::new(move |_path, transition, _observed| {
            record.lock().unwrap().push(*transition);
            Err(CaptureFailure::Retry(FsError::IdentityChanged))
        }));

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: item,
            operation_id: operation,
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace,
        };
        let error = match capture_local_change(
            &fixture.account,
            &scheduler,
            *workspace.as_uuid(),
            &request,
            &cancel,
        )
        .await
        {
            Ok(_) => panic!("a refused pending transition never lets the capture proceed"),
            Err(error) => error,
        };
        assert!(
            matches!(error, CaptureFailure::Retry(FsError::IdentityChanged)),
            "got {error:?}"
        );
        // The transition ran for the exact identity the durable intent stores.
        assert_eq!(
            *seen.lock().unwrap(),
            vec![PendingTransition::Convert {
                identity: PlaceholderIdentity::file(workspace, item, version),
                generation: 1,
            }]
        );
        // Ordering: the durable capture registration preceded the transition
        // (a refusal earlier would have left no row at all) and no byte was
        // staged past it; the source keeps its bytes and ordinary state.
        let row = fixture
            .account
            .snapshot(fixture.connection, request.snapshot_id)
            .await
            .unwrap()
            .expect("the capture registration precedes the transition");
        assert_eq!(row.status, hfdrive_state::SnapshotStatus::Capturing);
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true),
            "a refused transition stages nothing"
        );
        assert_eq!(std::fs::read(&source).unwrap(), b"pending bytes");
        fixture.state.close().await.unwrap();
    }

    /// The stamped USN is rebound into the durable observation before the
    /// read binds — never left stale for the watcher's change detection or
    /// the post-commit publication guards — and after a successful conversion
    /// the coherent read is bound to exactly the converted placeholder
    /// identity: the plain source is never read as one. A retry of the same
    /// durable publication derives the identity again from the stored intent:
    /// the same value, never a duplicate.
    #[tokio::test]
    async fn the_stamped_usn_is_rebound_and_the_read_binds_to_the_converted_placeholder() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        let staging = fixture.directory.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let source = fixture.root.join("first.txt");
        std::fs::write(&source, b"first bytes").unwrap();
        let (item, operation, version) = pending_create(&fixture, "first.txt", 11).await;
        let workspace = fixture.workspace;
        let stamped = hfdrive_windows::filesystem::volume::query_file_state(&source)
            .unwrap()
            .usn;

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        seams::install_placeholder_transition(Box::new(move |_path, transition, observed| {
            record.lock().unwrap().push(*transition);
            // The transition lands and stamps the source's current USN.
            Ok(PendingTransitionOutcome::Applied { usn: observed.usn })
        }));

        let scheduler = crate::scheduler::Scheduler::new(Default::default());
        let cancel = CancellationToken::new();
        let request = CaptureRequest {
            connection_id: fixture.connection,
            source: source.clone(),
            staging_dir: staging.clone(),
            item_id: item,
            operation_id: operation,
            snapshot_id: SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            expected: None,
            workspace,
        };
        let expected_identity = PlaceholderIdentity::file(workspace, item, version);
        for attempt in 0..2 {
            let error = match capture_local_change(
                &fixture.account,
                &scheduler,
                *workspace.as_uuid(),
                &request,
                &cancel,
            )
            .await
            {
                Ok(_) => {
                    panic!("the read is bound to the converted placeholder, not the plain file")
                }
                Err(error) => error,
            };
            assert!(
                matches!(error, CaptureFailure::Retry(FsError::IdentityChanged)),
                "attempt {attempt}: got {error:?}"
            );
        }
        // Both the attempt and its retry/restart adopt the stored identity.
        let expected = PendingTransition::Convert {
            identity: expected_identity,
            generation: 1,
        };
        assert_eq!(*seen.lock().unwrap(), vec![expected, expected]);
        // The stamped USN is the durable observation's cursor now: the
        // watcher reads the provider's own transition as bookkeeping, never
        // as a fresh local edit.
        let observation = fixture
            .account
            .observation(fixture.connection, item)
            .await
            .unwrap()
            .expect("the intent recorded its observation");
        assert_eq!(observation.generation, 1);
        assert_eq!(
            observation.observed_usn,
            stamped.map(|usn| u64::try_from(usn).unwrap())
        );
        // The source was never staged from and never mutated by the simulated
        // transition: its bytes and ordinary state are the user's.
        assert!(
            std::fs::read_dir(&staging)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(true)
        );
        assert_eq!(std::fs::read(&source).unwrap(), b"first bytes");
        let after = hfdrive_windows::filesystem::volume::query_file_state(&source).unwrap();
        assert!(
            !hfdrive_windows::filesystem::volume::placeholder_state(
                after.identity.attributes,
                after.identity.reparse_tag,
            )
            .is_placeholder()
        );
        fixture.state.close().await.unwrap();
    }
}
