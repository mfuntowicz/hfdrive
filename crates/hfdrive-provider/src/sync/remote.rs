//! The remote effect boundary of the synchronization engine.
//!
//! Every network-visible effect of the sync loop goes through [`RemoteOps`]:
//! managed-`HEAD` reads, guarded publication, uncertain-write resolution,
//! staged native-Xet payload upload checkpoints and bounded range reads. The
//! production implementation [`LiveRemote`] composes the delivered
//! `hfdrive-publication` coordinator (guarded conditional `HEAD` CAS over the
//! explicit supplemental S3 pair) with the drive-bound `hfdrive-hf` native
//! bucket store (Xet payloads and metadata). A read-only connection uses the
//! same boundary with publication disabled: native reads always work, every
//! mutation reports [`RemoteError::ReadOnly`].
//!
//! Nothing here invents success. Cancellation and transport failure after a
//! request was dispatched surface as [`RemoteError::Cancelled`] /
//! [`RemoteError::Transport`] and are resolved by ancestry reconciliation,
//! never by blind replay.

use hfdrive_core::format::HeadV1;
use hfdrive_core::ids::{CommitId, ItemId, OperationId, WorkspaceId};
use hfdrive_core::storage::{ByteRange, ObjectRef, OrdinaryPath, StableSnapshot};
use hfdrive_hf::{CasCommitCheckpoint, IngestionCheckpoint, NativeError};
use hfdrive_publication::ancestry::AncestryCursor;
use hfdrive_publication::coordinator::{
    InitOutcome, PublicationCandidate, PublishResult, UncertainResolution,
};
use hfdrive_publication::transport::{ControlKey, ControlRecord, MAX_CONTROL_RECORD_BYTES};
use hfdrive_publication::{MetadataRecord, OpaqueEtag, OrdinaryTransport, PublicationError};
use hfdrive_state::RetryClass;
use tokio_util::sync::CancellationToken;

use crate::sync::ordinary_remote::{
    self, OrdinaryCursor, OrdinaryEntry, OrdinaryGuard, OrdinaryListing, OrdinaryObject,
    OrdinaryWriteOutcome, SyncRecord,
};

/// Unified, non-secret remote failure. Retry classification is explicit so
/// the outbox can park work instead of spinning.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("sign-in is required before remote work")]
    NeedsSignIn,
    #[error("remote access was denied")]
    PermissionDenied,
    #[error("supplemental publication authorization is missing")]
    StorageSetupRequired,
    #[error("the connection is read-only for this operation")]
    ReadOnly,
    #[error("remote format is unsupported")]
    UnsupportedFormat,
    #[error("a referenced immutable remote object is unavailable")]
    RemoteContentUnavailable,
    #[error("remote transport failed")]
    Transport,
    #[error("the committed-ancestry search could not decide; retry")]
    SearchIncomplete,
    #[error("remote service throttled this connection")]
    RateLimited { retry_after_seconds: Option<u64> },
    #[error("the staged source changed after capture")]
    SourceChanged,
    #[error("remote request was cancelled")]
    Cancelled,
    #[error("remote request was rejected: {detail}")]
    Rejected { detail: String },
    #[error("remote response violated the storage contract")]
    InvalidResponse,
}

impl RemoteError {
    /// Durable retry classification for the outbox.
    pub fn retry_class(&self) -> RetryClass {
        match self {
            RemoteError::NeedsSignIn => RetryClass::NeedsAuth,
            RemoteError::PermissionDenied | RemoteError::ReadOnly => RetryClass::NeedsUser,
            RemoteError::StorageSetupRequired => RetryClass::NeedsUser,
            RemoteError::RateLimited { .. }
            | RemoteError::Transport
            | RemoteError::SearchIncomplete => RetryClass::Backoff,
            RemoteError::RemoteContentUnavailable => RetryClass::Backoff,
            RemoteError::Cancelled => RetryClass::None,
            RemoteError::UnsupportedFormat
            | RemoteError::SourceChanged
            | RemoteError::Rejected { .. }
            | RemoteError::InvalidResponse => RetryClass::NeedsUser,
        }
    }

    /// Next attempt hint in milliseconds, when the service supplied one.
    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            RemoteError::RateLimited {
                retry_after_seconds,
            } => retry_after_seconds.map(|s| s.saturating_mul(1000)),
            _ => None,
        }
    }
}

impl From<PublicationError> for RemoteError {
    fn from(error: PublicationError) -> Self {
        match error {
            PublicationError::NeedsSignIn => RemoteError::NeedsSignIn,
            PublicationError::PermissionDenied => RemoteError::PermissionDenied,
            PublicationError::StorageSetupRequired => RemoteError::StorageSetupRequired,
            PublicationError::UnsupportedFormat => RemoteError::UnsupportedFormat,
            PublicationError::RemoteContentUnavailable => RemoteError::RemoteContentUnavailable,
            PublicationError::Cancelled => RemoteError::Cancelled,
            PublicationError::Absent | PublicationError::InvalidResponse => {
                RemoteError::InvalidResponse
            }
            PublicationError::Transport => RemoteError::Transport,
            PublicationError::SourceChanged => RemoteError::SourceChanged,
            PublicationError::SearchIncomplete => RemoteError::SearchIncomplete,
            PublicationError::XetRequired => RemoteError::Rejected {
                detail: "native Xet capability is required for this object".to_owned(),
            },
            PublicationError::ImmutableRecordConflict => RemoteError::Rejected {
                detail: "an immutable record would be overwritten".to_owned(),
            },
            PublicationError::BindingMismatch => RemoteError::Rejected {
                detail: "publication identity, binding, and credentials do not agree".to_owned(),
            },
            PublicationError::RecordTooLarge | PublicationError::KeyOutOfScope => {
                RemoteError::Rejected {
                    detail: "publication record out of scope".to_owned(),
                }
            }
            PublicationError::InvalidCredentialRecord => RemoteError::StorageSetupRequired,
        }
    }
}

impl From<NativeError> for RemoteError {
    fn from(error: NativeError) -> Self {
        match error {
            NativeError::NeedsSignIn => RemoteError::NeedsSignIn,
            NativeError::PermissionDenied => RemoteError::PermissionDenied,
            NativeError::RemoteContentUnavailable => RemoteError::RemoteContentUnavailable,
            NativeError::RateLimited {
                retry_after_seconds,
            } => RemoteError::RateLimited {
                retry_after_seconds,
            },
            NativeError::Transport => RemoteError::Transport,
            NativeError::Cancelled => RemoteError::Cancelled,
            NativeError::SourceChanged => RemoteError::SourceChanged,
            NativeError::XetRequired
            | NativeError::InvalidRange
            | NativeError::IdentityMismatch
            | NativeError::AlreadyExists
            | NativeError::TooManyEntries
            | NativeError::InvalidRequest { .. }
            | NativeError::InvalidResponse => RemoteError::Rejected {
                detail: "native request rejected".to_owned(),
            },
        }
    }
}

/// A committed managed `HEAD`. The strong ETag exists only when the read
/// came from the one GET body+ETag response of the S3 publication transport;
/// a native-only read carries no ETag and therefore can never authorize a
/// conditional write.
#[derive(Debug, Clone)]
pub struct RemoteHead {
    pub head: HeadV1,
    pub etag: Option<OpaqueEtag>,
}

/// The established identity a committed `HEAD` must match before any round
/// uses it as a baseline: this connection's workspace and its durable root
/// item. A `HEAD` naming either differently is never this drive's baseline —
/// it is a different (or foreign) workspace and requires explicit connection,
/// never a relabel of queued local work.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RemoteIdentity {
    pub workspace: WorkspaceId,
    pub root_item: ItemId,
}

impl RemoteIdentity {
    /// Refuses a `HEAD` that names another workspace or root item before any
    /// round can use it as a baseline: such a record belongs to a different
    /// managed drive (or is foreign) and must never relabel this connection's
    /// baseline or queued local work.
    pub fn check_head(self, head: &HeadV1) -> Result<(), RemoteError> {
        if head.workspace_id != self.workspace || head.root_item_id != self.root_item {
            return Err(RemoteError::InvalidResponse);
        }
        Ok(())
    }
}

/// Sequential reader over an immutable object's bytes.
pub trait RangeSource: Send + 'static {
    /// Next ordered chunk, `None` at end of the requested range.
    fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<Bytes>, RemoteError>> + Send;

    /// Stop reading; the underlying stream is cancelled.
    fn cancel(&mut self);
}

/// Native metadata from one direct exact-key ordinary-object observation.
/// Unlike an inventory entry, this evidence is captured at the instant the
/// caller proves a cleanup premise; no supplemental object transport is used.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeOrdinaryMetadata {
    pub size: u64,
    pub content_id: Option<String>,
}

/// Real in-flight progress of one payload upload: the transport's own
/// running **processing estimate**, recorded at observed boundaries while
/// the upload runs and read by durable journal writers with their own
/// bounded write cadence. The SDK derives the count from its logical-byte
/// accounting (`GroupProgressReport::total_bytes_completed`), which credits
/// content-addressed dedup hits as processed without transmitting them — so
/// it shows real forward movement but is never transmitted bytes, server
/// acceptance or durable completion (the payload's durable boundary is
/// [`RemoteOps::commit_payload_cas`]). Values are never a plan, never wire
/// bytes (`total_transfer_bytes_completed` is deliberately not used) and
/// never an extrapolation, and the meter is monotone, so a late or repeated
/// report can never walk the estimate backwards.
///
/// Session contract: a session that starts fresh restarts this meter at its
/// `0` start — that first sample is what durably resets a stale count for
/// the payload — and a reused session immediately reports the preserved
/// count it continues from.
#[derive(Default)]
pub struct UploadProgress {
    completed: std::sync::atomic::AtomicU64,
    reports: std::sync::atomic::AtomicU64,
    advanced: tokio::sync::Notify,
}

impl UploadProgress {
    /// One meter for one payload upload.
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    /// Records the running processing count at an observed boundary. A `0`
    /// is a fresh SDK session starting its count — it resets any value left
    /// by a dead session, since the count's monotonicity is per session —
    /// and every other count only advances.
    pub fn acknowledge(&self, completed: u64) {
        self.reports
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if completed == 0 {
            self.completed
                .store(0, std::sync::atomic::Ordering::Relaxed);
        } else {
            self.completed
                .fetch_max(completed, std::sync::atomic::Ordering::Relaxed);
        }
        self.advanced.notify_one();
    }

    /// The latest observed processing count (see the type docs: never
    /// durable completion and never transmitted bytes).
    pub fn completed(&self) -> u64 {
        self.completed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether any session has reported a sample — sample presence tracked
    /// independently of the value, so an observed `0` is distinguishable
    /// from silence.
    pub fn reported(&self) -> bool {
        self.reports.load(std::sync::atomic::Ordering::Relaxed) > 0
    }

    /// Wakes after the next [`Self::acknowledge`].
    pub async fn advanced(&self) {
        self.advanced.notified().await;
    }
}

/// The remote effect boundary for one connection.
///
/// The three payload stages are separate calls so the caller can persist each
/// durable Xet checkpoint (`IngestionCheckpoint`, `CasCommitCheckpoint`)
/// **before** dispatching the next external boundary. Stages are idempotent
/// and content-addressed: re-driving an already-completed stage after a crash
/// reproduces the same binding and never rewrites an immutable key.
pub trait RemoteOps: Send + Sync + 'static {
    type Reader: RangeSource;
    type Events: crate::remote_watch::RemoteEvents;
    /// The bounded chunk source ordinary object reads stream through.
    type OrdinaryReader: hfdrive_publication::OrdinaryChunks;

    /// The drive-bound event source for remote invalidations.
    fn event_source(&self) -> Result<Self::Events, RemoteError>;

    /// One bounded read of the managed `HEAD`. `None` means the managed
    /// prefix has no `HEAD` (uninitialized). Read-only connections read
    /// through the native small-record path and never receive an ETag.
    /// A `HEAD` naming another workspace is refused before it can become a
    /// baseline; the root-item half of the identity check is
    /// [`RemoteIdentity::check_head`] at the round level, because the
    /// connection's root item is not part of this boundary.
    fn read_head(
        &self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<RemoteHead>, RemoteError>> + Send;

    /// Guarded initialization (`If-None-Match: *`); never overwrites a
    /// racing winner.
    fn initialize(
        &self,
        candidate: PublicationCandidate,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<InitOutcome, RemoteError>> + Send;

    /// Exactly one conditional replacement (`If-Match`) against the preserved
    /// head (`expected` supplies both the base commit identity and its strong
    /// ETag). A native-only head read without an ETag is never a valid base.
    fn publish(
        &self,
        expected: &RemoteHead,
        candidate: PublicationCandidate,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PublishResult, RemoteError>> + Send;

    /// Resolves a dispatched-but-uncertain publication by walking committed
    /// ancestry. Cancellation-safe at every fetch.
    fn resolve_uncertain(
        &self,
        candidate: &PublicationCandidate,
        cursor: Option<AncestryCursor>,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<UncertainResolution, RemoteError>> + Send;

    /// Bounded committed-ancestry search for one operation identifier.
    fn find_committed_operation(
        &self,
        from: CommitId,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<CommitId>, RemoteError>> + Send;

    /// Bounded canonical read of one immutable metadata record body. Read-only
    /// connections read through the native bounded record path.
    fn read_metadata(
        &self,
        record: MetadataRecord,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Bytes, RemoteError>> + Send;

    /// Stage 1: hand the flushed snapshot to native Xet ingestion. Idempotent
    /// per snapshot and target: a retry after a failed durable checkpoint save
    /// finds the compatible live session and returns its checkpoint without
    /// aborting it or ingesting again; check/ingest/park are one critical
    /// section so concurrent retries cannot both miss the same session.
    fn ingest_payload(
        &self,
        snapshot: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<IngestionCheckpoint, RemoteError>> + Send;

    /// Stage 1 with real in-flight progress: `progress` receives the
    /// transport's running send/processing estimate as ingestion reads the
    /// payload (see [`UploadProgress`]) — never planned sizes, never wire
    /// bytes and never durable completion. The default reports nothing
    /// between the durable boundaries (it is only the plain
    /// [`Self::ingest_payload`]); the native path reports the SDK's own
    /// observed logical-byte estimate while ingestion runs.
    fn ingest_payload_progress(
        &self,
        snapshot: &StableSnapshot,
        progress: &UploadProgress,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<IngestionCheckpoint, RemoteError>> + Send {
        let _ = progress;
        self.ingest_payload(snapshot, cancel)
    }

    /// Stage 2: CAS-commit previously ingested content. This call is the
    /// payload upload's durable completion boundary: the ingested bytes are
    /// only durably uploaded once it returns, so a blocked or rejected CAS
    /// commit is never completed payload progress.
    fn commit_payload_cas(
        &self,
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<CasCommitCheckpoint, RemoteError>> + Send;

    /// Stage 2 with the live processing estimate carried through the CAS
    /// interval: the SDK flushes its final buffered block(s) — possibly the
    /// whole payload — inside `commit()` and credits them to its logical
    /// byte counter there, so the meter keeps running until the commit
    /// returns. The default reports nothing beyond the plain
    /// [`Self::commit_payload_cas`].
    fn commit_payload_cas_progress(
        &self,
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        progress: &UploadProgress,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<CasCommitCheckpoint, RemoteError>> + Send {
        let _ = progress;
        self.commit_payload_cas(snapshot, ingested, cancel)
    }

    /// Settle a parked ingest session after a failed checkpoint handoff: a
    /// session still writing block uploads is aborted (and drained) instead
    /// of being retained; only a quiescent one — nothing of it still writing
    /// — stays parked for reuse. The default has nothing parked.
    fn settle_parked_ingest(&self, snapshot: &StableSnapshot) -> impl Future<Output = ()> + Send {
        let _ = snapshot;
        async {}
    }

    /// Stage 3: bind the committed content to its exact managed key.
    fn bind_payload(
        &self,
        snapshot: &StableSnapshot,
        committed: &CasCommitCheckpoint,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<ObjectRef, RemoteError>> + Send;

    /// Open one bounded ordered range over an immutable object. There is no
    /// whole-file fallback. `cache` is the provider-wide clean range cache
    /// owned by the shared scheduler.
    fn open_range(
        &self,
        object: &ObjectRef,
        range: ByteRange,
        cache: &hfdrive_hf::RangeCache,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Self::Reader, RemoteError>> + Send;

    /// Real native read-authorization probe for the bound bucket.
    fn probe_read(
        &self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<(), RemoteError>> + Send;

    /// Real native write-authorization probe for the bound bucket.
    fn probe_write(
        &self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<(), RemoteError>> + Send;

    /// One page of the raw ordinary bucket tree (the whole tree, including
    /// the managed `.hfdrive/` namespace — classification is the caller's).
    /// A walk that reaches `next: None` covered the whole tree; a listing gap
    /// is never an absence and never a deletion.
    fn list_ordinary(
        &self,
        cursor: Option<OrdinaryCursor>,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryListing, RemoteError>> + Send;

    /// Direct native metadata observation of one exact ordinary key. `None`
    /// is the observed absence of this key at this instant. This proof never
    /// uses an inventory snapshot or the supplemental object transport.
    /// Boundaries without native metadata support fail closed for cleanup.
    fn observe_ordinary_native(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<NativeOrdinaryMetadata>, RemoteError>> + Send {
        let _ = (path, cancel);
        async { Err(RemoteError::ReadOnly) }
    }

    /// Direct observation of one exact ordinary key. `None` is the observed
    /// absence of this key at this instant — never a listing gap and never a
    /// deletion proof. The returned object carries the exact size and the
    /// strong validator of the single response observed.
    fn observe_ordinary(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<OrdinaryObject>, RemoteError>> + Send;

    /// Whole-object `GET` streamed in bounded chunks (never whole-file
    /// buffering). The reader's `observed()` evidence is captured from the
    /// very response carrying the bytes; a body that disagrees with it is
    /// [`RemoteError::InvalidResponse`], never a quiet success. A `GET` 404
    /// is the path-scoped disappearance of this exact key at this instant —
    /// [`RemoteError::RemoteContentUnavailable`] here, never a deletion proof
    /// and never an invalid response; every other malformed answer stays
    /// [`RemoteError::InvalidResponse`].
    fn open_ordinary(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Self::OrdinaryReader, RemoteError>> + Send;

    /// One guarded ordinary write from a flushed stable capture. Creation is
    /// `If-None-Match: *`; replacement is exactly one `If-Match` on the
    /// strong validator captured when the write was planned (or the preserved
    /// guard evidence of its transition) — never a freshly observed ETag,
    /// which could authorize overwriting an intervening Hub edit. There is
    /// no unguarded fallback and no delete/rename-cleanup.
    /// [`OrdinaryWriteOutcome::Committed`] carries matched destination
    /// evidence; an answer that did not identify the destination is
    /// `Ambiguous` and is settled against actual destination bytes before
    /// anything is recorded.
    fn write_ordinary(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        source: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWriteOutcome, RemoteError>> + Send;

    /// One bounded read of the per-path sync agreement record
    /// (`.hfdrive/sync/entries/<path-hash>.json`). Body and strong validator
    /// come from the one GET response when a supplemental transport exists; a
    /// native-only read carries `validator: None` and can never authorize a
    /// conditional write. A missing record means the path was never uploaded —
    /// never a deletion.
    fn read_sync_record(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<SyncRecord>, RemoteError>> + Send;

    /// One guarded write of the per-path sync agreement record. Creation is
    /// `If-None-Match: *`; replacement is exactly one `If-Match` on the
    /// preserved record validator. The control answers carry no destination
    /// evidence, so an unevidenced success surfaces as `Ambiguous` and is
    /// settled against the record object's actual bytes. There is no DELETE.
    fn write_sync_record(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        bytes: Bytes,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWriteOutcome, RemoteError>> + Send;
}

// ---------------------------------------------------------------------------
// Production implementation
// ---------------------------------------------------------------------------

use bytes::Bytes;
use hfdrive_core::storage::{ImmutableKey, RemotePrefix};
use hfdrive_hf::UploadSource;
use hfdrive_hf::{HeadRead, NativeBucketStore, NativeControl, NativeLease};

/// Completion of one evicted session's drain: the failure handler for the
/// same key awaits it, so a provider permit is never released while an
/// eviction is still stopping an old upload.
#[derive(Default)]
struct DrainCompletion {
    done: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl DrainCompletion {
    fn finish(&self) {
        self.done.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            if self.done.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// One target's parked-ingest state: the live session awaiting its CAS and
/// the generations that were replaced or evicted and are still stopping.
/// Both live in **one** map behind **one** lock: moving a session into its
/// drain is a single map update, so a concurrent failure handler or retry
/// can never observe the key with neither the session nor its drain visible.
/// Draining runs outside the lock; only the completing generation removes
/// its own handle.
struct ParkedIngest<T: hfdrive_auth::TokenSource> {
    live: Option<(hfdrive_hf::StagedIngested<T>, u64)>,
    draining: Vec<std::sync::Arc<DrainCompletion>>,
}

impl<T: hfdrive_auth::TokenSource> Default for ParkedIngest<T> {
    fn default() -> Self {
        Self {
            live: None,
            draining: Vec::new(),
        }
    }
}

/// Live remote boundary: native Xet payloads through the drive-bound
/// [`NativeBucketStore`], guarded publication through the coordinator when
/// the connection has supplemental publication credentials. Read-only
/// connections carry no coordinator: committed state is materialized through
/// the native bounded record reads and range streams.
pub struct LiveRemote<
    T: hfdrive_auth::TokenSource,
    S: hfdrive_publication::coordinator::PublicationStore,
> {
    native: NativeBucketStore<T>,
    control: NativeControl<T>,
    publication: Option<PublicationCoordinator<NativeBucketStore<T>, S>>,
    /// Live sessions bridge ordinary ingestion and CAS commit. A cache miss
    /// after restart follows the durable-checkpoint recovery path below.
    /// Each parked session carries the processing count its ingest observed,
    /// so a reused session can re-report it instead of losing the movement
    /// to a meter that never saw it. Replaced and evicted generations stay
    /// visible here as registered drains until their uploads have actually
    /// stopped (see [`Self::drain_parked_session`]).
    pending_ingested: tokio::sync::Mutex<std::collections::HashMap<String, ParkedIngest<T>>>,
    /// Weak per-target locks serialize check/ingest/insert without blocking
    /// unrelated uploads. Entries disappear when no attempt holds a lock.
    ingest_locks: tokio::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
}

use hfdrive_publication::coordinator::PublicationCoordinator;

impl<T, S> LiveRemote<T, S>
where
    T: hfdrive_auth::TokenSource + 'static,
    S: hfdrive_publication::coordinator::PublicationStore + 'static,
{
    /// `publication` is `None` for read-only connections and for writable
    /// connections whose supplemental authorization is not set up yet: native
    /// reads stay available and mutations report [`RemoteError::ReadOnly`] /
    /// [`RemoteError::StorageSetupRequired`].
    pub fn new(
        native: NativeBucketStore<T>,
        control: NativeControl<T>,
        publication: Option<PublicationCoordinator<NativeBucketStore<T>, S>>,
    ) -> Self {
        Self {
            native,
            control,
            publication,
            pending_ingested: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            ingest_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Move a live session into its registered drain under the map's one
    /// lock: the key is never invisible — a concurrent failure handler or
    /// retry sees either the live session or the drain, never neither.
    /// Returns the drain's completion handle and the session for the
    /// outside-lock drain.
    fn start_drain_locked(
        pending: &mut std::collections::HashMap<String, ParkedIngest<T>>,
        target: &str,
        session: hfdrive_hf::StagedIngested<T>,
    ) -> (
        std::sync::Arc<DrainCompletion>,
        hfdrive_hf::StagedIngested<T>,
    ) {
        let completion = std::sync::Arc::new(DrainCompletion::default());
        pending
            .entry(target.to_owned())
            .or_default()
            .draining
            .push(completion.clone());
        (completion, session)
    }

    /// The drain itself runs outside the map lock; only the completing
    /// generation removes its own handle — a newer session or a newer drain
    /// under the same key is never disturbed.
    async fn drain_parked_session(
        &self,
        target: &str,
        session: hfdrive_hf::StagedIngested<T>,
        completion: std::sync::Arc<DrainCompletion>,
    ) {
        let _ = session.abort_and_drain().await;
        completion.finish();
        let mut pending = self.pending_ingested.lock().await;
        if let Some(entry) = pending.get_mut(target) {
            entry
                .draining
                .retain(|existing| !std::sync::Arc::ptr_eq(existing, &completion));
            if entry.live.is_none() && entry.draining.is_empty() {
                pending.remove(target);
            }
        }
    }

    async fn target_ingest_lock(&self, target: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.ingest_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(target).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(target.to_owned(), std::sync::Arc::downgrade(&lock));
        lock
    }

    /// The drive binding this remote serves.
    pub fn binding(&self) -> &hfdrive_core::storage::DriveBinding {
        self.native.binding()
    }

    /// The drive-bound event source for one remote watch worker.
    pub fn event_source(&self) -> Result<crate::remote_watch::StoreEvents<T>, RemoteError> {
        let lease = self.lease()?;
        Ok(crate::remote_watch::StoreEvents::new(
            self.native.clone(),
            lease,
        ))
    }

    fn lease(&self) -> Result<NativeLease, RemoteError> {
        self.native.capture_lease().map_err(Into::into)
    }

    fn publication(&self) -> Result<&PublicationCoordinator<NativeBucketStore<T>, S>, RemoteError> {
        self.publication
            .as_ref()
            .ok_or(RemoteError::StorageSetupRequired)
    }

    /// The supplemental S3 store that drives every ordinary object and sync
    /// control operation. A connection without supplemental publication
    /// capability (a read-only attach) never receives one: every ordinary
    /// operation that needs it reports [`RemoteError::ReadOnly`] and
    /// dispatches nothing at all.
    fn ordinary_store(&self) -> Result<&S, RemoteError> {
        self.publication
            .as_ref()
            .map(|publication| publication.store())
            .ok_or(RemoteError::ReadOnly)
    }

    fn metadata_key(
        record: MetadataRecord,
        prefix: &RemotePrefix,
    ) -> hfdrive_core::storage::RelativeKey {
        prefix.immutable_key(match record {
            MetadataRecord::Version(id) => ImmutableKey::Version(id),
            MetadataRecord::Catalog(id) => ImmutableKey::Catalog(id),
            MetadataRecord::Commit(id) => ImmutableKey::Commit(id),
        })
    }

    /// The one ingestion boundary, shared by the plain and progress-carrying
    /// entry points: `report` receives the transport's observed processing
    /// estimates (nothing, for the plain call).
    async fn ingest_payload_inner(
        &self,
        snapshot: &StableSnapshot,
        report: &(dyn Fn(u64) + Send + Sync),
        cancel: &CancellationToken,
    ) -> Result<IngestionCheckpoint, RemoteError> {
        let target_key = self
            .native
            .binding()
            .prefix
            .immutable_key(ImmutableKey::Payload(snapshot.upload_id))
            .to_string();
        let target_lock = self.target_ingest_lock(&target_key).await;
        let _target_guard = target_lock.lock().await;
        loop {
            let mut stale = None;
            {
                let mut pending = self.pending_ingested.lock().await;
                let entry = pending.entry(target_key.clone()).or_default();
                if let Some((stage, observed)) = entry.live.as_ref() {
                    let checkpoint = stage.checkpoint();
                    if checkpoint.size == snapshot.size && checkpoint.sha256 == snapshot.sha256 {
                        // A previous attempt crossed ingestion but failed before
                        // its checkpoint was saved. The live session is already
                        // the required evidence; do not ingest it a second time.
                        // The reused session continues the same movement, so its
                        // preserved count is re-reported rather than reset.
                        report(*observed);
                        return Ok(checkpoint);
                    }
                }
                if let Some((session, _)) = entry.live.take() {
                    // A mismatching live session is stale: it moves into its
                    // registered drain in the same map update that frees the
                    // slot, so the key is never invisible.
                    stale = Some(Self::start_drain_locked(&mut pending, &target_key, session));
                } else if !entry.draining.is_empty() {
                    // A replaced generation is still stopping: never spawn a
                    // fresh session beside a live old upload.
                    let waits = entry.draining.clone();
                    drop(pending);
                    for completion in waits {
                        completion.wait().await;
                    }
                    continue;
                }
            }
            if let Some((completion, session)) = stale {
                // HF Drive patch: release the stale session completely —
                // abort AND join its block uploads — before the retry below
                // may spawn a fresh one.
                self.drain_parked_session(&target_key, session, completion)
                    .await;
            }
            break;
        }
        // Ordinary ingestion crosses the boundary once and parks the live
        // StagedIngested for CAS. The per-target guard makes a concurrent
        // retry observe this session instead of performing another ingest.
        // The tracking report carries the session's observed count so it can
        // be parked (and later re-reported) with the session.
        let observed = std::sync::atomic::AtomicU64::new(0);
        let track = |completed: u64| {
            observed.fetch_max(completed, std::sync::atomic::Ordering::Relaxed);
            report(completed);
        };
        let (ingested, checkpoint) = self
            .reingest_verified(snapshot, None, cancel, &track)
            .await?;
        {
            // Bounded: a session whose commit never runs must not hold SDK
            // resources open forever (dropping a handle alone does not abort
            // it). An evicted session is recovered from its durable checkpoint.
            const MAX_PENDING_INGESTED: usize = 8;
            let mut drains = Vec::new();
            let mut pending = self.pending_ingested.lock().await;
            while pending
                .values()
                .filter(|entry| entry.live.is_some())
                .count()
                >= MAX_PENDING_INGESTED
            {
                let Some(idle) = pending
                    .iter()
                    .find_map(|(key, entry)| entry.live.is_some().then(|| key.clone()))
                else {
                    break;
                };
                let entry = pending.get_mut(&idle).expect("present entry");
                let (session, _) = entry.live.take().expect("present live session");
                // The generation's drain is registered in the same map
                // update that frees the slot: the key is never invisible.
                let completion = std::sync::Arc::new(DrainCompletion::default());
                entry.draining.push(completion.clone());
                drains.push((idle, completion, session));
            }
            let entry = pending.entry(checkpoint.target_key.clone()).or_default();
            let previous = entry.live.replace((
                ingested,
                observed.load(std::sync::atomic::Ordering::Relaxed),
            ));
            if let Some((session, _)) = previous {
                let completion = std::sync::Arc::new(DrainCompletion::default());
                entry.draining.push(completion.clone());
                drains.push((checkpoint.target_key.clone(), completion, session));
            }
            drop(pending);
            // HF Drive patch: release every replaced generation completely —
            // abort AND join its block uploads — before returning; each
            // drain stays registered under its key until its upload has
            // actually stopped, so a concurrent failure handler can await it.
            for (target, completion, session) in drains {
                self.drain_parked_session(&target, session, completion)
                    .await;
            }
        }
        Ok(checkpoint)
    }

    /// Re-derives the staged upload chain for `snapshot` and re-verifies the
    /// durable ingestion checkpoint before returning the ingested stage. The
    /// redo is content-addressed and idempotent. It runs only when no live
    /// staged session reproduces the durable checkpoint: crash recovery
    /// ([`RemoteOps::commit_payload_cas`] with an empty session cache) and an
    /// [`RemoteOps::ingest_payload`] retry whose first ingestion has no
    /// surviving compatible session — never a retry whose session is already
    /// parked. `expect`'s identity (target key, Xet file id, size, digest)
    /// must be reproduced exactly; the SDK task id is session-local and never
    /// compared.
    async fn reingest_verified(
        &self,
        snapshot: &StableSnapshot,
        expect: Option<&IngestionCheckpoint>,
        cancel: &CancellationToken,
        report: &(dyn Fn(u64) + Send + Sync),
    ) -> Result<(hfdrive_hf::StagedIngested<T>, IngestionCheckpoint), RemoteError> {
        // HF Drive patch: the fresh session's `0` — the meter reset and the
        // persisted zero — is emitted by the store **after** the SDK commit
        // exists. A zero handed out before that can stand for a session that
        // never started and lose the dead session's last real count.
        let lease = self.lease()?;
        let staged = self.native.begin_upload(
            &lease,
            ImmutableKey::Payload(snapshot.upload_id),
            UploadSource::Snapshot(snapshot.clone()),
        )?;
        let (ingested, checkpoint) = staged.ingest_with_progress(cancel, report).await?;
        if let Some(expect) = expect
            && !same_ingestion(expect, &checkpoint)
        {
            // The recovered checkpoint disagrees with what the snapshot
            // produced: release the session completely (aborting and joining
            // its block uploads) and demand recapture, never a bind.
            let _ = ingested.abort_and_drain().await;
            return Err(RemoteError::SourceChanged);
        }
        Ok((ingested, checkpoint))
    }

    /// The one CAS boundary, shared by the plain and progress-carrying entry
    /// points: `progress` is the live meter and `report` receives the
    /// transport's observed processing counts through the CAS interval
    /// (nothing, for the plain call).
    async fn commit_payload_cas_inner(
        &self,
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        report: &(dyn Fn(u64) + Send + Sync),
        cancel: &CancellationToken,
    ) -> Result<CasCommitCheckpoint, RemoteError> {
        // Ordinary path: consume the live session ingest_payload parked under
        // this exact target key — one ingestion, one CAS commit. No live
        // session (crash recovery) or a session that does not reproduce the
        // journal's checkpoint falls back to reingest_verified, which
        // re-ingests once and re-verifies the checkpoint identity before any
        // commit; the SDK task id is session-local and never compared.
        let mut stale = None;
        let mut cached = None;
        {
            let mut pending = self.pending_ingested.lock().await;
            let entry = pending.entry(ingested.target_key.clone()).or_default();
            let parked = entry.live.as_ref().map(|(stage, _)| stage.checkpoint());
            match parked {
                Some(live) if same_ingestion(&live, ingested) => {
                    cached = entry.live.take();
                }
                Some(_) => {
                    // Stale session under this key: it moves into its
                    // registered drain in the same map update, and the
                    // recovery below waits for the stop before spawning a
                    // fresh one.
                    let (session, _) = entry.live.take().expect("present live session");
                    let completion = std::sync::Arc::new(DrainCompletion::default());
                    entry.draining.push(completion.clone());
                    stale = Some((completion, session));
                }
                None => {}
            }
        }
        if let Some((completion, session)) = stale {
            self.drain_parked_session(&ingested.target_key, session, completion)
                .await;
        }
        let ingested_stage = match cached {
            Some((stage, _)) => stage,
            None => {
                // Crash recovery genuinely re-processes the payload: the
                // fresh session restarts the meter and reports its `0` start
                // like any other — but never beside a replaced generation
                // whose uploads are still being stopped under this key.
                loop {
                    let waits = {
                        let pending = self.pending_ingested.lock().await;
                        pending
                            .get(&ingested.target_key)
                            .map(|entry| entry.draining.clone())
                            .unwrap_or_default()
                    };
                    if waits.is_empty() {
                        break;
                    }
                    for completion in waits {
                        completion.wait().await;
                    }
                }
                self.reingest_verified(snapshot, Some(ingested), cancel, report)
                    .await?
                    .0
            }
        };
        let (_committed, checkpoint) = ingested_stage
            .commit_cas_with_progress(cancel, report)
            .await?;
        Ok(checkpoint)
    }
}

/// The two durable ingestion checkpoints describe the same content-addressed
/// ingestion. The SDK task id is session-local and never part of this
/// identity: recovery reproduces the binding evidence, not the task handle.
fn same_ingestion(left: &IngestionCheckpoint, right: &IngestionCheckpoint) -> bool {
    left.target_key == right.target_key
        && left.xet_file_id == right.xet_file_id
        && left.size == right.size
        && left.sha256 == right.sha256
}

/// The failure of one ordinary `GET` at the remote boundary. A 404 is the
/// path-scoped disappearance of that exact key at that instant — the
/// listed-object race where the key vanished before the read — and maps to
/// [`RemoteError::RemoteContentUnavailable`] so the caller can isolate it to
/// that one path. It is never a deletion proof, and every other invalid
/// answer keeps its exact classification: a malformed response is still
/// [`RemoteError::InvalidResponse`], a transport failure still
/// [`RemoteError::Transport`].
fn ordinary_get_error(error: PublicationError) -> RemoteError {
    match error {
        PublicationError::Absent => RemoteError::RemoteContentUnavailable,
        other => other.into(),
    }
}

/// Reader over `hf-hf`'s bounded ordered range stream.
pub struct NativeRangeReader {
    inner: hfdrive_hf::RangeReader,
}

impl RangeSource for NativeRangeReader {
    async fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<Bytes>, RemoteError> {
        self.inner.next_chunk(cancel).await.map_err(Into::into)
    }

    fn cancel(&mut self) {
        self.inner.cancel();
    }
}

impl<T> RemoteOps for LiveRemote<T, hfdrive_publication::S3Transport>
where
    T: hfdrive_auth::TokenSource + 'static,
{
    type Reader = NativeRangeReader;
    type Events = crate::remote_watch::StoreEvents<T>;
    type OrdinaryReader = hfdrive_publication::OrdinaryRead;

    fn event_source(&self) -> Result<Self::Events, RemoteError> {
        LiveRemote::event_source(self)
    }

    async fn read_head(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<RemoteHead>, RemoteError> {
        match self.publication.as_ref() {
            Some(publication) => {
                let head = publication.read_head_with_etag(cancel).await?;
                Ok(head.map(|head| RemoteHead {
                    head: head.head,
                    etag: Some(head.etag),
                }))
            }
            None => {
                // Native validated small-record read; no ETag exists on this
                // path and none is fabricated.
                let lease = self.lease()?;
                let binding = self.native.binding();
                match self
                    .control
                    .read_head_record(&lease, &binding.bucket, &binding.prefix, cancel)
                    .await?
                {
                    HeadRead::Missing => Ok(None),
                    HeadRead::TooLarge { .. } => Err(RemoteError::UnsupportedFormat),
                    HeadRead::Record(record) => {
                        match record.format {
                            hfdrive_hf::HeadFormat::V1 { .. } => {}
                            hfdrive_hf::HeadFormat::Newer { .. } => {
                                return Err(RemoteError::UnsupportedFormat);
                            }
                            hfdrive_hf::HeadFormat::Foreign => {
                                return Err(RemoteError::InvalidResponse);
                            }
                        }
                        let head = hfdrive_core::format::from_head_bytes(&record.bytes)
                            .map_err(|_| RemoteError::InvalidResponse)?;
                        Ok(Some(RemoteHead { head, etag: None }))
                    }
                }
            }
        }
    }

    async fn initialize(
        &self,
        candidate: PublicationCandidate,
        cancel: &CancellationToken,
    ) -> Result<InitOutcome, RemoteError> {
        Ok(self
            .publication()?
            .initialize_if_absent(candidate, cancel)
            .await?)
    }

    async fn publish(
        &self,
        expected: &RemoteHead,
        candidate: PublicationCandidate,
        cancel: &CancellationToken,
    ) -> Result<PublishResult, RemoteError> {
        // The coordinator validates `candidate.commit.parent` against the
        // preserved base head and refuses any reused immutable identifier
        // before writing anything.
        let etag = expected
            .etag
            .as_ref()
            .ok_or(RemoteError::StorageSetupRequired)?;
        let base = hfdrive_publication::coordinator::HeadVersion {
            head: expected.head.clone(),
            etag: etag.clone(),
        };
        Ok(self
            .publication()?
            .publish_if_match(&base, candidate, cancel)
            .await?)
    }

    async fn resolve_uncertain(
        &self,
        candidate: &PublicationCandidate,
        cursor: Option<AncestryCursor>,
        cancel: &CancellationToken,
    ) -> Result<UncertainResolution, RemoteError> {
        Ok(self
            .publication()?
            .resolve_uncertain_write(candidate, cursor, cancel)
            .await?)
    }

    async fn find_committed_operation(
        &self,
        from: CommitId,
        operation: OperationId,
        cancel: &CancellationToken,
    ) -> Result<Option<CommitId>, RemoteError> {
        Ok(self
            .publication()?
            .find_committed_operation(from, operation, cancel)
            .await?)
    }

    async fn read_metadata(
        &self,
        record: MetadataRecord,
        cancel: &CancellationToken,
    ) -> Result<Bytes, RemoteError> {
        match self.publication.as_ref() {
            Some(publication) => Ok(publication.read_metadata(record, cancel).await?.into_body()),
            None => {
                let lease = self.lease()?;
                let binding = self.native.binding();
                let key = Self::metadata_key(record, &binding.prefix);
                let body = self
                    .native
                    .read_record(&lease, &key, record.max_bytes(), cancel)
                    .await?;
                body.ok_or(RemoteError::RemoteContentUnavailable)
            }
        }
    }

    async fn ingest_payload(
        &self,
        snapshot: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> Result<IngestionCheckpoint, RemoteError> {
        self.ingest_payload_inner(snapshot, &|_| {}, cancel).await
    }

    async fn ingest_payload_progress(
        &self,
        snapshot: &StableSnapshot,
        progress: &UploadProgress,
        cancel: &CancellationToken,
    ) -> Result<IngestionCheckpoint, RemoteError> {
        self.ingest_payload_inner(
            snapshot,
            &|completed| progress.acknowledge(completed),
            cancel,
        )
        .await
    }

    async fn commit_payload_cas(
        &self,
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        cancel: &CancellationToken,
    ) -> Result<CasCommitCheckpoint, RemoteError> {
        self.commit_payload_cas_inner(snapshot, ingested, &|_| {}, cancel)
            .await
    }

    async fn commit_payload_cas_progress(
        &self,
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        progress: &UploadProgress,
        cancel: &CancellationToken,
    ) -> Result<CasCommitCheckpoint, RemoteError> {
        self.commit_payload_cas_inner(
            snapshot,
            ingested,
            &|completed| progress.acknowledge(completed),
            cancel,
        )
        .await
    }

    /// HF Drive patch (see `vendor/xet-core/README.md`): settle a parked
    /// ingest session after a failed handoff (the checkpoint save did not
    /// land). A session still writing block uploads is aborted and drained
    /// instead of being retained; only a quiescent one — nothing of it still
    /// writing — stays parked for reuse.
    async fn settle_parked_ingest(&self, snapshot: &StableSnapshot) {
        // The same key builder ingestion parks under (`.hfdrive/objects/<id>`
        // — the prefixed immutable key, never a bare relative path).
        let target_key = self
            .native
            .binding()
            .prefix
            .immutable_key(ImmutableKey::Payload(snapshot.upload_id))
            .to_string();
        // The in-flight decision, the eviction and the drain registration are
        // ONE map update: a concurrent failure handler (or a retry) can never
        // observe the key with neither the session nor its drain visible.
        let mut drains = Vec::new();
        let mut waits = Vec::new();
        {
            let mut pending = self.pending_ingested.lock().await;
            if let Some(entry) = pending.get_mut(&target_key) {
                if entry
                    .live
                    .as_ref()
                    .is_some_and(|(stage, _)| stage.block_uploads_inflight())
                {
                    let (session, _) = entry.live.take().expect("present live session");
                    let completion = std::sync::Arc::new(DrainCompletion::default());
                    entry.draining.push(completion.clone());
                    drains.push((completion, session));
                }
                waits.extend(entry.draining.iter().cloned());
            }
        }
        for (completion, session) in drains {
            self.drain_parked_session(&target_key, session, completion)
                .await;
            tracing::info!(
                target_key = %target_key,
                "hfdrive: settled a parked ingest session still writing block uploads after a failed handoff"
            );
        }
        // A concurrent eviction may be draining this key's old generations
        // right now: the failure handler waits for those stops too, so the
        // permit is never released while an old upload is still running.
        for completion in waits {
            completion.wait().await;
        }
    }

    async fn bind_payload(
        &self,
        snapshot: &StableSnapshot,
        committed: &CasCommitCheckpoint,
        cancel: &CancellationToken,
    ) -> Result<ObjectRef, RemoteError> {
        let lease = self.lease()?;
        let staged = self.native.resume_committed(&lease, snapshot, committed)?;
        let bound = staged.bind(cancel).await?;
        bound
            .payload_ref(&self.native.binding().prefix)
            .map_err(Into::into)
    }

    async fn open_range(
        &self,
        object: &ObjectRef,
        range: ByteRange,
        cache: &hfdrive_hf::RangeCache,
        cancel: &CancellationToken,
    ) -> Result<NativeRangeReader, RemoteError> {
        let lease = self.lease()?;
        let reader = self
            .native
            .open_range_cached(&lease, object, range, cache, cancel)
            .await?;
        Ok(NativeRangeReader { inner: reader })
    }

    async fn probe_read(&self, cancel: &CancellationToken) -> Result<(), RemoteError> {
        let lease = self.lease()?;
        Ok(self.native.check_native_read(&lease, cancel).await?)
    }

    async fn probe_write(&self, cancel: &CancellationToken) -> Result<(), RemoteError> {
        let lease = self.lease()?;
        Ok(self.native.check_native_write(&lease, cancel).await?)
    }

    async fn list_ordinary(
        &self,
        cursor: Option<OrdinaryCursor>,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryListing, RemoteError> {
        // The raw bucket tree, everything included: classification into the
        // ordinary tree (and the reserved `.hfdrive/` namespace) is the
        // caller's. A page walk that ends without a continuation covered the
        // whole tree; nothing here infers absence from a gap.
        let lease = self.lease()?;
        let cursor = cursor
            .map(|cursor| hfdrive_hf::PageCursor::new(cursor.as_str().to_owned()))
            .transpose()
            .map_err(|_| RemoteError::InvalidResponse)?;
        let page = self
            .native
            .list_tree_page(&lease, None, true, 1000, cursor, cancel)
            .await?;
        Ok(OrdinaryListing {
            entries: page
                .entries
                .into_iter()
                .map(|entry| OrdinaryEntry {
                    key: entry.key,
                    size: entry.size,
                    is_file: matches!(entry.kind, hfdrive_hf::PathKind::File),
                    modified: entry.mtime,
                    // The native read-only content identity (Xet id) travels
                    // with the listing: unchanged and same-size changed bytes
                    // are distinguished without reading — or writing — any
                    // object.
                    content_id: entry.xet_file_id.map(|id| id.as_str().to_owned()),
                })
                .collect(),
            next: page
                .next
                .map(|next| OrdinaryCursor::new(next.as_str().to_owned())),
        })
    }

    async fn observe_ordinary_native(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> Result<Option<NativeOrdinaryMetadata>, RemoteError> {
        let lease = self.lease()?;
        let Some(metadata) = self
            .native
            .ordinary_file_metadata(&lease, path, cancel)
            .await?
        else {
            return Ok(None);
        };
        if metadata.key != *path {
            return Err(RemoteError::InvalidResponse);
        }
        Ok(Some(NativeOrdinaryMetadata {
            size: metadata.size,
            content_id: metadata.xet_file_id.map(|id| id.as_str().to_owned()),
        }))
    }

    async fn observe_ordinary(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> Result<Option<OrdinaryObject>, RemoteError> {
        let store = self.ordinary_store()?;
        let lease = self.lease()?;
        match OrdinaryTransport::observe(store, &lease, path, cancel).await {
            Ok(observation) => Ok(Some(OrdinaryObject::from_observation(&observation))),
            // Observed absence of this exact key at this instant.
            Err(PublicationError::Absent) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    async fn open_ordinary(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> Result<Self::OrdinaryReader, RemoteError> {
        let store = self.ordinary_store()?;
        let lease = self.lease()?;
        match OrdinaryTransport::open(store, &lease, path, ordinary_remote::chunk_bound(), cancel)
            .await
        {
            Ok(reader) => Ok(reader),
            Err(error) => Err(ordinary_get_error(error)),
        }
    }

    async fn write_ordinary(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        source: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        let store = self.ordinary_store()?;
        let lease = self.lease()?;
        let write = match guard {
            OrdinaryGuard::Create => {
                OrdinaryTransport::create(store, &lease, path, source, cancel).await?
            }
            OrdinaryGuard::Replace(expected) => {
                OrdinaryTransport::replace(store, &lease, path, source, &expected, cancel).await?
            }
        };
        Ok(ordinary_remote::write_outcome(write))
    }

    async fn read_sync_record(
        &self,
        path: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> Result<Option<SyncRecord>, RemoteError> {
        if !ordinary_remote::check_entry_grammar(path) {
            return Err(RemoteError::InvalidResponse);
        }
        let key = ControlKey::path_entry(path);
        let lease = self.lease()?;
        match self.publication.as_ref() {
            Some(publication) => match publication.store().read_control(&lease, &key, cancel).await
            {
                Ok(record) => {
                    // Body and strong validator come from the one response.
                    let validator = Some(record.etag().clone());
                    Ok(Some(SyncRecord {
                        bytes: record.into_body(),
                        validator,
                    }))
                }
                Err(PublicationError::Absent) => Ok(None),
                Err(error) => Err(error.into()),
            },
            None => {
                // Native validated small-record read for read-only
                // connections; no validator exists on this path and none is
                // ever fabricated.
                let body = self
                    .native
                    .read_record(&lease, key.relative(), MAX_CONTROL_RECORD_BYTES, cancel)
                    .await?;
                Ok(body.map(|bytes| SyncRecord {
                    bytes,
                    validator: None,
                }))
            }
        }
    }

    async fn write_sync_record(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        bytes: Bytes,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        if !ordinary_remote::check_entry_grammar(path) {
            return Err(RemoteError::InvalidResponse);
        }
        let store = self.ordinary_store()?;
        let key = ControlKey::path_entry(path);
        let body = ControlRecord::new(bytes)?;
        let lease = self.lease()?;
        let outcome = match guard {
            OrdinaryGuard::Create => store.create_control(&lease, &key, body, cancel).await?,
            OrdinaryGuard::Replace(expected) => {
                store
                    .replace_control(&lease, &key, &expected, body, cancel)
                    .await?
            }
        };
        // The control answers carry no destination evidence: an unevidenced
        // success surfaces as Ambiguous and is settled against the record
        // object's actual bytes before anything is recorded.
        Ok(ordinary_remote::control_outcome(outcome))
    }
}

/// Reads one immutable version record and returns its payload binding. The
/// record itself is the proof of the binding: workspace agreement and a
/// present Xet identifier are required, and a missing referenced record is
/// retryable `RemoteContentUnavailable`, never deletion.
pub async fn version_object<R: RemoteOps>(
    remote: &R,
    workspace: hfdrive_core::ids::WorkspaceId,
    version: hfdrive_core::ids::VersionId,
    cancel: &CancellationToken,
) -> Result<ObjectRef, RemoteError> {
    let record = version_record(remote, workspace, version, cancel).await?;
    Ok(ObjectRef {
        key: record.object_key,
        sha256: record.sha256,
        size: record.size,
        xet_file_id: record.xet_file_id.ok_or(RemoteError::InvalidResponse)?,
    })
}

/// Reads one immutable version record with its display metadata. Used by
/// history restore: the historical record is the proof of the binding and is
/// never rewritten — a restore publishes a fresh version record that reuses
/// the exact bound payload reference.
pub async fn version_record<R: RemoteOps>(
    remote: &R,
    workspace: hfdrive_core::ids::WorkspaceId,
    version: hfdrive_core::ids::VersionId,
    cancel: &CancellationToken,
) -> Result<hfdrive_core::format::VersionV1, RemoteError> {
    let body = remote
        .read_metadata(MetadataRecord::Version(version), cancel)
        .await?;
    let record = hfdrive_core::format::from_version_bytes(&body)
        .map_err(|_| RemoteError::InvalidResponse)?;
    if record.workspace_id != workspace || record.version_id != version {
        return Err(RemoteError::InvalidResponse);
    }
    Ok(record)
}

// The coordinator types above are re-exported for callers building candidates.

#[cfg(test)]
mod tests {
    //! Deterministic regressions for the ordinary ingest -> CAS-commit path:
    //! exactly one ingestion per snapshot — the live [`hfdrive_hf::StagedIngested`]
    //! session is reused for the CAS commit, never aborted and re-ingested — and
    //! crash recovery that re-ingests only when no live staged session exists.
    //! The Xet CAS is a local fixture (`local://`) and the only HTTP surface is
    //! the bucket's `xet-write-token` refresh route (one eager refresh per Xet
    //! session), so refresh hits count real ingestions. No external network.

    use super::*;

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hfdrive_auth::{
        AuthorizationAuthority, AuthorizationError, AuthorizationLease, SecretAccessToken,
        TokenSource,
    };
    use hfdrive_core::ids::{AccountKey, UploadId, WorkspaceId};
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, DriveBinding, Namespace, OwnerId, OwnerKind,
        PayloadKey, Sha256Digest,
    };
    use hfdrive_hf::{NativeApi, NativeConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    const SECRET_MARKER: &str = "SECRET_MARKER_HFDRIVE_REMOTE_TEST";

    struct Stub {
        lease: AuthorizationLease,
        account: AccountKey,
    }

    impl TokenSource for Stub {
        fn access_token(
            &self,
            _account: AccountKey,
        ) -> impl Future<Output = Result<Arc<SecretAccessToken>, AuthorizationError>> + Send
        {
            let account = self.account;
            async move {
                Ok(Arc::new(SecretAccessToken::new(
                    Zeroizing::new(SECRET_MARKER.to_owned()),
                    account,
                    1,
                    u64::MAX,
                )))
            }
        }

        fn refresh_after_unauthorized(
            &self,
            _account: AccountKey,
            _rejected_generation: u64,
        ) -> impl Future<Output = Result<Arc<SecretAccessToken>, AuthorizationError>> + Send
        {
            let account = self.account;
            async move {
                Ok(Arc::new(SecretAccessToken::new(
                    Zeroizing::new(SECRET_MARKER.to_owned()),
                    account,
                    2,
                    u64::MAX,
                )))
            }
        }

        fn authorization_lease(
            &self,
            _account: AccountKey,
        ) -> Result<AuthorizationLease, AuthorizationError> {
            Ok(self.lease.clone())
        }
    }

    /// A gate holding native xorb uploads at their CAS request: the client
    /// has sent the request and waits for the server's acceptance, so the
    /// block upload is real, live, and not yet durable. `arrived` counts the
    /// POSTs the gate has actually received — readiness observes the CAS
    /// side of the upload, never an internal counter that could be bumped
    /// before the task is even polled.
    #[derive(Default)]
    struct XorbGate {
        armed: std::sync::atomic::AtomicBool,
        arrived: std::sync::atomic::AtomicUsize,
        /// Signals when a gated POST has actually been parked at the CAS:
        /// tests synchronize on the real network event, never on a
        /// diagnostic counter.
        parked: tokio::sync::Notify,
    }

    struct Fixture {
        addr: std::net::SocketAddr,
        token_refreshes: Arc<AtomicUsize>,
        batches: Arc<AtomicUsize>,
        xorb_gate: Arc<XorbGate>,
        _task: tokio::task::JoinHandle<()>,
    }

    /// Local HTTP fixture: the bucket's `xet-write-token` refresh route (the
    /// only HTTP call one ingestion performs) and the exact-key batch bind.
    async fn fixture(cas_url: String) -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        fixture_on(listener, cas_url).await
    }

    /// The same fixture serving its own HTTP CAS surface (`{addr}/cas`):
    /// dedup queries and upload grants 404 (a miss; no grants offered, so
    /// the legacy `/v1/xorbs` upload path is used), and a legacy xorb POST
    /// is gateable through [`Fixture::xorb_gate`].
    async fn cas_fixture() -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        fixture_on(listener, format!("http://{addr}/cas")).await
    }

    async fn fixture_on(listener: TcpListener, cas_url: String) -> Fixture {
        let addr = listener.local_addr().unwrap();
        let token_refreshes = Arc::new(AtomicUsize::new(0));
        let batches = Arc::new(AtomicUsize::new(0));
        let xorb_gate = Arc::new(XorbGate::default());
        let task = tokio::spawn({
            let token_refreshes = token_refreshes.clone();
            let batches = batches.clone();
            let xorb_gate = xorb_gate.clone();
            async move {
                'accept: loop {
                    let Ok((mut socket, _)) = listener.accept().await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = socket.read(&mut chunk).await else {
                            continue 'accept;
                        };
                        if n == 0 {
                            continue 'accept;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_length {
                        let Ok(n) = socket.read(&mut chunk).await else {
                            continue 'accept;
                        };
                        if n == 0 {
                            continue 'accept;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let mut parts = head.split_whitespace();
                    let method = parts.next().unwrap_or("").to_uppercase();
                    let path = parts.next().unwrap_or("").to_string();
                    eprintln!("[fixture] {method} {path}");
                    if xorb_gate.armed.load(Ordering::SeqCst)
                        && method == "POST"
                        && path.contains("/v1/xorbs/")
                    {
                        // Gated native xorb: hold the CAS acceptance so the
                        // block upload stays in-flight — off the accept loop,
                        // since the rest of the ingestion keeps being served
                        // while this one waits. The body streams in (chunked,
                        // no content length), so the holder drains it and
                        // then just holds the response.
                        xorb_gate.arrived.fetch_add(1, Ordering::SeqCst);
                        xorb_gate.parked.notify_waiters();
                        tokio::spawn(async move {
                            let mut drain = [0u8; 4096];
                            while let Ok(n) = socket.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        });
                        continue;
                    }
                    let response = if method == "GET" && path.ends_with("/xet-write-token") {
                        token_refreshes.fetch_add(1, Ordering::SeqCst);
                        let body = serde_json::json!({
                            "casUrl": cas_url,
                            "exp": 4_000_000_000u64,
                            "accessToken": "fixture-cas-token",
                        })
                        .to_string();
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    } else if method == "POST" && path.ends_with("/batch") {
                        batches.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"success":true,"processed":1,"succeeded":1,"failed":[]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    } else if method == "POST" && path.contains("/v1/xorbs/") {
                        // The same-operation retry must cross its ingestion
                        // boundary again. Accept ungated xorbs so its early
                        // block uploads cannot fail before that checkpoint;
                        // the gated first attempt still exercises cancellation
                        // with the CAS request live.
                        let body = r#"{"was_inserted":true}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}"
                            .to_owned()
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.flush().await;
                    let _ = socket.shutdown().await;
                }
            }
        });
        Fixture {
            addr,
            token_refreshes,
            batches,
            xorb_gate,
            _task: task,
        }
    }

    fn drive_binding(account: AccountKey) -> DriveBinding {
        DriveBinding {
            account_key: account,
            bucket: BucketBinding {
                bucket_id: BucketId::new("64b000000000000000000003".to_owned()).unwrap(),
                bucket_name: BucketName::new("single".to_owned()).unwrap(),
                owner_id: OwnerId::new("subject-1".to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                owner_namespace: Namespace::new("ns".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
            workspace_id: WorkspaceId::new(),
        }
    }

    fn live_remote(
        endpoint: String,
        binding: DriveBinding,
        cache_dir: std::path::PathBuf,
    ) -> LiveRemote<Stub, hfdrive_publication::S3Transport> {
        live_remote_with_upload_concurrency(endpoint, binding, cache_dir, 2)
    }

    /// A live remote whose SDK admits one block upload at a time: a second
    /// upload genuinely waits on the first one's permit.
    fn live_remote_with_upload_concurrency(
        endpoint: String,
        binding: DriveBinding,
        cache_dir: std::path::PathBuf,
        upload_concurrency: usize,
    ) -> LiveRemote<Stub, hfdrive_publication::S3Transport> {
        let xet_limits = hfdrive_hf::XetLimits {
            upload_concurrency,
            ..hfdrive_hf::XetLimits::default()
        };
        let config = NativeConfig {
            endpoint: endpoint.clone(),
            xet_cache_dir: cache_dir,
            xet_limits,
            ..NativeConfig::default()
        };
        let account = binding.account_key;
        let tokens = Arc::new(Stub {
            lease: AuthorizationAuthority::new(account, 1)
                .activate()
                .expect("fresh authority activates"),
            account,
        });
        let api = NativeApi::new(tokens, account, endpoint).unwrap();
        let native = NativeBucketStore::new(api.clone(), binding, config.clone()).unwrap();
        let control = NativeControl::new(api, config);
        LiveRemote::new(native, control, None)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ordinary_upload_ingests_once_and_recovery_reingests_only_without_a_live_session() {
        let temp = tempfile::tempdir().unwrap();
        let payload = b"one ingestion per snapshot, never two".to_vec();
        let source = temp.path().join("source.bin");
        std::fs::write(&source, &payload).unwrap();
        let upload_id = UploadId::new();
        let snapshot = StableSnapshot {
            snapshot_id: hfdrive_core::ids::SnapshotId::new(),
            upload_id,
            path: source,
            size: payload.len() as u64,
            sha256: Sha256Digest::of(&payload),
        };
        let account = AccountKey::from_subject("https://huggingface.co", "remote-single-ingest");
        let cas_url = format!("local://{}", temp.path().join("cas").display());
        let server = fixture(cas_url).await;
        let endpoint = format!("http://{}", server.addr);
        let binding = drive_binding(account);
        let cancel = CancellationToken::new();

        // Ordinary path: ingestion parks the live StagedIngested session and
        // the CAS commit consumes it. One ingestion, no abort-then-re-ingest.
        let live = live_remote(
            endpoint.clone(),
            binding.clone(),
            temp.path().join("cache-live"),
        );
        let checkpoint = live.ingest_payload(&snapshot, &cancel).await.unwrap();
        assert_eq!(
            server.token_refreshes.load(Ordering::SeqCst),
            1,
            "ingestion crosses its boundary exactly once"
        );
        assert_eq!(
            checkpoint.target_key,
            format!(".hfdrive/objects/{upload_id}")
        );
        assert_eq!(checkpoint.size, snapshot.size);
        assert_eq!(checkpoint.sha256, snapshot.sha256);
        let retried = live.ingest_payload(&snapshot, &cancel).await.unwrap();
        assert!(same_ingestion(&checkpoint, &retried));
        assert_eq!(
            server.token_refreshes.load(Ordering::SeqCst),
            1,
            "a checkpoint-save retry reuses the live ingestion"
        );

        let committed = live
            .commit_payload_cas(&snapshot, &checkpoint, &cancel)
            .await
            .unwrap();
        assert_eq!(
            server.token_refreshes.load(Ordering::SeqCst),
            1,
            "the CAS commit reuses the live session and never re-ingests the same snapshot"
        );
        assert_eq!(committed.target_key, checkpoint.target_key);
        assert_eq!(committed.xet_file_id, checkpoint.xet_file_id);
        assert_eq!(committed.size, checkpoint.size);
        assert_eq!(committed.sha256, checkpoint.sha256);

        let object = live
            .bind_payload(&snapshot, &committed, &cancel)
            .await
            .unwrap();
        assert_eq!(object.key, PayloadKey::new(upload_id));
        assert_eq!(object.xet_file_id, checkpoint.xet_file_id);
        assert_eq!(object.size, snapshot.size);
        assert_eq!(object.sha256, snapshot.sha256);
        assert_eq!(
            server.batches.load(Ordering::SeqCst),
            1,
            "binding posts exactly one exact-key batch operation"
        );

        // Crash recovery: a fresh boundary holds no live staged session, so the
        // durable checkpoint is re-ingested exactly once and re-verified before
        // its commit. The SDK task id is session-local and never compared.
        let mut journal = checkpoint.clone();
        journal.sdk_task_id += 1;
        let recovered = live_remote(
            endpoint.clone(),
            binding.clone(),
            temp.path().join("cache-recovered"),
        );
        let resumed = recovered
            .commit_payload_cas(&snapshot, &journal, &cancel)
            .await
            .unwrap();
        assert_eq!(
            server.token_refreshes.load(Ordering::SeqCst),
            2,
            "recovery re-ingests exactly once and only when no live staged session exists"
        );
        assert_eq!(resumed.target_key, checkpoint.target_key);
        assert_eq!(resumed.xet_file_id, checkpoint.xet_file_id);
        assert_eq!(resumed.size, checkpoint.size);
        assert_eq!(resumed.sha256, checkpoint.sha256);

        // A checkpoint that does not describe this snapshot is a recapture
        // demand (SourceChanged), never a commit and never a bind.
        let mut foreign = checkpoint.clone();
        foreign.size += 1;
        let error = recovered
            .commit_payload_cas(&snapshot, &foreign, &cancel)
            .await
            .expect_err("a mismatched recovered checkpoint must not commit");
        assert!(matches!(error, RemoteError::SourceChanged));
    }

    /// Stage a real content upload under the fixture's root: the item row,
    /// the create intent and the source bytes the publisher will capture.
    async fn record_content_entry(
        account: &hfdrive_state::AccountStore,
        connection: hfdrive_core::ids::ConnectionId,
        root_item: ItemId,
        root: &std::path::Path,
        name: &str,
        bytes: &[u8],
    ) -> hfdrive_state::OutboxEntry {
        let item = ItemId::new();
        let operation = OperationId::new();
        let version = hfdrive_core::ids::VersionId::new();
        let upload = UploadId::new();
        std::fs::write(root.join(name), bytes).unwrap();
        let modified_at = "2026-12-04T00:00:00Z";
        let entry = crate::sync::outbox::intent_entry(
            connection,
            operation,
            Some(item),
            Some(hfdrive_core::ids::CommitId::new()),
            None,
            1,
            &crate::sync::outbox::SyncIntent::Create {
                item_id: *item.as_uuid(),
                parent_id: *root_item.as_uuid(),
                name: name.to_owned(),
                kind: crate::sync::outbox::IntentKind::File,
                content: Some(crate::sync::outbox::PendingContent {
                    upload_id: *upload.as_uuid(),
                    version_id: *version.as_uuid(),
                    modified_at: modified_at.to_owned(),
                }),
            },
        )
        .unwrap();
        let source_row = hfdrive_state::ItemRecord {
            connection_id: connection,
            item_id: item,
            parent_id: Some(root_item),
            name: name.to_owned(),
            name_key: String::from_utf8(hfdrive_core::names::collision_key(name))
                .expect("collision keys are UTF-8"),
            kind: hfdrive_state::ItemKind::File,
            revision: operation,
            content_version_id: None,
            deleted: false,
            metadata_json: serde_json::json!({ "size": bytes.len(), "modified_at": modified_at }),
        };
        account
            .record_observed_work(Some(source_row), entry, None)
            .await
            .unwrap();
        account
            .outbox_entry(connection, operation)
            .await
            .unwrap()
            .unwrap()
    }

    /// The failed handoff settles through the **production publisher**: a
    /// real `upload_entry` run drives capture → ingest → the
    /// ingestion-checkpoint save, that save fails for real (the durable
    /// journal closes underneath it), and the publisher's own failure branch
    /// must settle the parked session — evicting it and terminating its
    /// still-writing native xorb before the upload path returns its permit.
    /// A test that calls the settle directly would pass even if the
    /// publisher stopped invoking it.
    #[tokio::test(flavor = "multi_thread")]
    async fn settle_parked_ingest_terminates_a_still_writing_native_xorb() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        // Distinct content crossing the SDK's xorb cut twice (`MAX_XORB_BYTES`,
        // 64 MiB) is a functional requirement of this test: the dedup worker
        // then spawns two native xorb uploads mid-ingestion, so block uploads
        // are genuinely live (and `block_uploads_inflight`) when the ingestion
        // boundary is crossed. A single-cut 65 MiB payload can finish ingestion
        // and fail the checkpoint before its freshly spawned upload is first
        // polled; the full second xorb gives the first upload real ingestion
        // work during which to reach CAS. Below the first cut the buffered xorb
        // is only uploaded at commit — there is nothing live to terminate.
        //
        // The first bytes carry a per-run nonce: the xorb is content-addressed
        // and the SDK's shared shard cache resumes already-uploaded xorbs, so
        // a byte-identical payload from an earlier run would be deduplicated
        // and no CAS POST would ever be dispatched.
        let payload_bytes = 129 * 1024 * 1024u64;
        let mut payload = vec![0u8; payload_bytes as usize];
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        for (counter, slot) in payload.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            slot.copy_from_slice(&((counter as u64) ^ nonce).to_le_bytes());
        }
        let entry = record_content_entry(
            &fixture.account,
            fixture.connection,
            fixture.root_item,
            &fixture.root,
            "gated.bin",
            &payload,
        )
        .await;

        let server = cas_fixture().await;
        server.xorb_gate.armed.store(true, Ordering::SeqCst);
        let endpoint = format!("http://{}", server.addr);
        // The remote uploads under the fixture's own binding, so the
        // publisher's state and its remote describe one workspace.
        let account_key =
            hfdrive_core::ids::AccountKey::from_subject("https://huggingface.co", "sync-fixture");
        let binding = DriveBinding {
            account_key,
            workspace_id: fixture.workspace,
            bucket: BucketBinding {
                bucket_id: BucketId::new("test-bucket".to_owned()).unwrap(),
                bucket_name: BucketName::new("test-bucket".to_owned()).unwrap(),
                owner_id: OwnerId::new("test-owner".to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                owner_namespace: Namespace::new("test-user".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
        };
        let live = live_remote_with_upload_concurrency(
            endpoint,
            binding,
            fixture.directory.path().join("cache-gated"),
            // The SDK-side block-upload concurrency (a different knob from
            // the provider slot below): the payload cuts two xorbs, both of
            // their block uploads park at the CAS gate — so the ingestion
            // boundary can cross with live native uploads — while any
            // further upload waits on a permit.
            2,
        );

        // Production dispatch shape: ONE provider upload slot. The failing
        // attempt holds it for its whole run and a real waiter queues on the
        // same scheduler permit behind it, exactly as a second dispatch
        // would. The free-space floor is zeroed: the staging admission
        // otherwise depends on the host's free disk, and the CI volume runs
        // near full.
        let scheduler = crate::scheduler::Scheduler::new(crate::scheduler::SchedulerConfig {
            upload_concurrency: 1,
            minimum_free_bytes: 0,
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let echo = tokio::sync::Mutex::new(crate::sync::observe::EchoTable::default());
        let root = fixture.root.clone();
        let staging = fixture.directory.path().to_path_buf();
        let ctx = crate::sync::publish::RoundContext {
            state: &fixture.account,
            remote: &live,
            connection: fixture.connection,
            workspace: fixture.workspace,
            root_item_id: fixture.root_item,
            device_id: hfdrive_core::ids::DeviceId::new(),
            mode: hfdrive_core::reconcile::ReconcileMode::Writable,
            root: &root,
            staging_dir: &staging,
            recovery_dir: &staging,
            scheduler: &scheduler,
            echo: &echo,
            plan_cache: &fixture.plan_cache,
            cancel: &cancel,
        };

        // The failure is pinned to the ingestion-checkpoint handoff write:
        // the predicate seam is armed before the flow, and only the journal
        // write that carries the crossed ingestion checkpoint fails — the
        // ingest's own progress persists land normally. No polling race.
        fixture
            .account
            .fail_next_ingested_checkpoint_journal()
            .await
            .unwrap();
        // The failing attempt holds the provider's ONE upload slot for its
        // whole run — the production dispatch shape: the controller admits
        // through this same permit — and a real waiter queues on the same
        // scheduler permit behind it, exactly as a second dispatch would.
        let attempt_permit = scheduler
            .acquire_upload(
                crate::scheduler::WorkClass::LocalEdit,
                *fixture.connection.as_uuid(),
                &cancel,
            )
            .await
            .expect("the failing attempt's provider permit");
        let probe_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
        let drive = async {
            // Synchronize on the actual CAS POST: the fixture signals when
            // the block upload's xorb request is parked at the gate — the
            // real network event, never a diagnostic counter. Bounded: a
            // flow that fails before dispatch completes the join with its
            // error instead of parking this wait forever.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(60), async {
                loop {
                    let parked = server.xorb_gate.parked.notified();
                    if server.xorb_gate.arrived.load(Ordering::SeqCst) >= 1 {
                        return;
                    }
                    parked.await;
                }
            })
            .await;
            // Then capture the parked session's live commit. A yield, not a
            // timer: the post-boundary park lives only until the failed
            // checkpoint's settle evicts it, and Windows timer granularity
            // is far coarser than that window.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while std::time::Instant::now() < deadline {
                {
                    let pending = live.pending_ingested.lock().await;
                    if let Some((stage, _)) = pending.values().find_map(|entry| entry.live.as_ref())
                    {
                        let commit = stage.upload_commit();
                        if commit.block_uploads_inflight() {
                            *probe_slot.lock().unwrap() = Some(commit);
                            break;
                        }
                    }
                }
                tokio::task::yield_now().await;
            }
        };
        // The failing flow runs to its failed handoff; the join is bounded,
        // so a flow that never advances fails here instead of hanging.
        let slot = async {
            let _permit = attempt_permit;
            crate::sync::publish::upload_entry(&ctx, &entry).await
        };
        // The waiter queues on the actual scheduler permit while the failing
        // attempt holds the only slot, and OBSERVES the old upload's state at
        // the moment the permit is handed to it.
        let handover = std::sync::Mutex::new(None);
        let waiter = async {
            let permit = scheduler
                .acquire_upload(
                    crate::scheduler::WorkClass::LocalEdit,
                    *fixture.connection.as_uuid(),
                    &cancel,
                )
                .await
                .expect("the waiting upload's permit");
            let probe = probe_slot.lock().unwrap().take();
            *handover.lock().unwrap() =
                Some(probe.is_some_and(|probe| !probe.block_uploads_inflight()));
            drop(permit);
        };
        let (result, (), ()) = tokio::time::timeout(std::time::Duration::from_secs(240), async {
            tokio::join!(slot, drive, waiter)
        })
        .await
        .expect("the bounded failing-upload handshake must finish");
        // The checkpoint failure happened with a REAL CAS POST in flight: the
        // quiescence handover below can never pass vacuously on an upload
        // that never existed.
        assert!(
            server.xorb_gate.arrived.load(Ordering::SeqCst) >= 1,
            "the checkpoint failure must occur with a live CAS POST parked at the gate; \
             flow result: {result:?}, xorb POSTs: {}, dedup batches: {}",
            server.xorb_gate.arrived.load(Ordering::SeqCst),
            server.batches.load(Ordering::SeqCst),
        );
        assert!(
            handover.lock().unwrap().unwrap_or(false),
            "the waiting dispatch must find the old upload quiescent at permit handover; \
             flow result: {result:?}, xorb POSTs: {}, token refreshes: {}",
            server.xorb_gate.arrived.load(Ordering::SeqCst),
            server.token_refreshes.load(Ordering::SeqCst),
        );
        assert!(
            matches!(result, Err(crate::sync::publish::PublishError::State(_))),
            "the real ingestion-checkpoint save fails the attempt: {result:?}"
        );
        assert!(
            live.pending_ingested.lock().await.is_empty(),
            "the still-writing session is evicted, not retained"
        );

        // The retry runs the ORIGINAL operation — the same capture identity
        // and upload id — on the entry as it now stands durably (the attempt
        // bound its staged capture through `Observed -> SnapshotReady`): a
        // dispatch re-reads its entry, and a stale struct must never recapture
        // over evidence-bearing capture state.
        server.xorb_gate.armed.store(false, Ordering::SeqCst);
        let retry_entry = fixture
            .account
            .outbox_entry(fixture.connection, entry.operation_id)
            .await
            .unwrap()
            .expect("the operation survives its failed attempt");
        let retry_slot = async {
            let _permit = scheduler
                .acquire_upload(
                    crate::scheduler::WorkClass::LocalEdit,
                    *fixture.connection.as_uuid(),
                    &cancel,
                )
                .await
                .expect("the retry's permit");
            crate::sync::publish::upload_entry(&ctx, &retry_entry).await
        };
        let _retry = tokio::time::timeout(std::time::Duration::from_secs(60), retry_slot)
            .await
            .expect("the bounded retry handshake must finish");
        // The retry runs the ORIGINAL operation — the same capture identity
        // and upload id — and crosses a fresh ingestion: the checkpoint
        // handoff write that phase 1 was forced to reject is now landed on
        // the operation's own transfer journal row. (The retry's CAS fate
        // past the boundary is the fixture's, not this test's subject; a
        // silently reused settled session could never cross the boundary
        // again — its block uploads were terminated above.)
        let rows = fixture
            .account
            .list_transfer_rows(fixture.connection, None, 32)
            .await
            .unwrap();
        let landed = rows.iter().any(|row| {
            row.transfer
                .sdk_resume_json
                .as_ref()
                .and_then(|value| value.get("ingested"))
                .is_some_and(|value| !value.is_null())
        });
        assert!(
            landed,
            "the retry lands the ingestion-checkpoint handoff the failed save rejected: {rows:?}"
        );
        // The one-lock generations registry: every completed drain removed
        // exactly its own generation — the failed attempt's drain never
        // disturbed the retry's parked entry, and no stale handle lingers.
        let stale_drains: usize = live
            .pending_ingested
            .lock()
            .await
            .values()
            .map(|entry| entry.draining.len())
            .sum();
        assert_eq!(
            stale_drains, 0,
            "a completing drain removes only its own generation"
        );
    }

    /// A connection without supplemental publication capability (a read-only
    /// attach) refuses every ordinary operation that needs the S3 transport
    /// before anything is dispatched; native listing/record reads stay on
    /// their own paths.
    #[tokio::test(flavor = "multi_thread")]
    async fn read_only_live_remote_refuses_ordinary_operations_explicitly() {
        let temp = tempfile::tempdir().unwrap();
        let account = AccountKey::from_subject("https://huggingface.co", "remote-read-only");
        let server = fixture(format!("local://{}", temp.path().join("cas").display())).await;
        let live = live_remote(
            format!("http://{}", server.addr),
            drive_binding(account),
            temp.path().join("cache-read-only"),
        );
        let cancel = CancellationToken::new();
        let path = OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap();
        let payload = b"never dispatched".to_vec();
        let source = temp.path().join("source.bin");
        std::fs::write(&source, &payload).unwrap();
        let snapshot = StableSnapshot {
            snapshot_id: hfdrive_core::ids::SnapshotId::new(),
            upload_id: UploadId::new(),
            path: source,
            size: payload.len() as u64,
            sha256: Sha256Digest::of(&payload),
        };

        assert!(matches!(
            live.observe_ordinary(&path, &cancel).await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            live.open_ordinary(&path, &cancel).await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            live.write_ordinary(&path, OrdinaryGuard::Create, &snapshot, &cancel)
                .await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            live.write_sync_record(
                &path,
                OrdinaryGuard::Create,
                bytes::Bytes::from_static(b"{}"),
                &cancel
            )
            .await,
            Err(RemoteError::ReadOnly)
        ));
        // The refusals are produced locally: no request ever reached the
        // fixture (its only routes are the Xet token refresh and batch bind).
        assert_eq!(server.token_refreshes.load(Ordering::SeqCst), 0);
        assert_eq!(server.batches.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn head_identity_requires_the_established_workspace_and_root() {
        let workspace = WorkspaceId::new();
        let root_item = ItemId::new();
        let identity = RemoteIdentity {
            workspace,
            root_item,
        };
        let head = HeadV1 {
            format: "hfdrive".to_owned(),
            schema_version: 1,
            workspace_id: workspace,
            root_item_id: root_item,
            commit_id: CommitId::new(),
            generation: hfdrive_core::ids::GenerationId::new(),
            required_features: hfdrive_core::format::required_features(),
        };
        identity.check_head(&head).unwrap();
        let mut wrong_workspace = head.clone();
        wrong_workspace.workspace_id = WorkspaceId::new();
        assert!(matches!(
            identity.check_head(&wrong_workspace),
            Err(RemoteError::InvalidResponse)
        ));
        let mut wrong_root = head;
        wrong_root.root_item_id = ItemId::new();
        assert!(matches!(
            identity.check_head(&wrong_root),
            Err(RemoteError::InvalidResponse)
        ));
    }

    #[tokio::test]
    async fn version_record_must_match_its_requested_immutable_key() {
        let workspace = WorkspaceId::new();
        let requested = hfdrive_core::ids::VersionId::new();
        let record = hfdrive_core::format::VersionV1 {
            format: "hfdrive".to_owned(),
            schema_version: 1,
            workspace_id: workspace,
            version_id: hfdrive_core::ids::VersionId::new(),
            object_key: hfdrive_core::storage::PayloadKey::new(UploadId::new()),
            size: 7,
            sha256: Sha256Digest::of(b"payload"),
            xet_file_id: None,
            display: hfdrive_core::format::DisplayMetadata {
                name: "file.txt".to_owned(),
                modified_at: "2026-01-01T00:00:00Z".to_owned(),
            },
        };
        assert_ne!(record.version_id, requested);
        let bytes = hfdrive_core::format::to_version_bytes(&record).unwrap();
        let remote = crate::sync::test_support::HeadOnlyRemote {
            metadata: Some(bytes::Bytes::from(bytes)),
            ..Default::default()
        };
        assert!(matches!(
            version_record(&remote, workspace, requested, &CancellationToken::new()).await,
            Err(RemoteError::InvalidResponse)
        ));
    }

    /// A GET 404 is the path-scoped disappearance of one exact key — the
    /// listed-object race where the key vanished before the read — and never
    /// an invalid response.
    #[test]
    fn ordinary_get_404_maps_to_path_scoped_disappearance() {
        assert!(matches!(
            ordinary_get_error(PublicationError::Absent),
            RemoteError::RemoteContentUnavailable
        ));
    }

    /// Every other ordinary GET failure keeps its exact classification:
    /// the 404 mapping never weakens invalid-response handling.
    #[test]
    fn ordinary_get_invalid_responses_stay_invalid() {
        assert!(matches!(
            ordinary_get_error(PublicationError::InvalidResponse),
            RemoteError::InvalidResponse
        ));
        assert!(matches!(
            ordinary_get_error(PublicationError::Transport),
            RemoteError::Transport
        ));
        assert!(matches!(
            ordinary_get_error(PublicationError::PermissionDenied),
            RemoteError::PermissionDenied
        ));
    }
}
