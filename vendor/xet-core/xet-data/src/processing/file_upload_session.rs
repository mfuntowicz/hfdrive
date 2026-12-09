use std::borrow::Cow;
use std::collections::HashMap;
#[cfg(not(target_family = "wasm"))]
use std::fs::File;
#[cfg(not(target_family = "wasm"))]
use std::io::Read;
use std::mem::{swap, take};
#[cfg(not(target_family = "wasm"))]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::future::Future;

#[cfg(not(target_family = "wasm"))]
use bytes::Bytes;
use more_asserts::*;
use tokio::sync::Mutex;
use tokio::task::{JoinHandle, JoinSet};
#[cfg(target_family = "wasm")]
use tokio_with_wasm::alias as tokio;
#[cfg(not(target_family = "wasm"))]
use tracing::Span;
use tracing::{Instrument, info_span, instrument};
use xet_client::cas_client::{Client, ProgressCallback};
use xet_core_structures::merklehash::MerkleHash;
use xet_core_structures::metadata_shard::file_structs::{FileDataSequenceEntry, MDBFileInfo};
use xet_core_structures::xorb_object::SerializedXorbObject;
use xet_runtime::core::XetContext;
use xet_runtime::utils::UniqueId;

use super::XetFileInfo;
use super::configurations::TranslatorConfig;
use super::file_cleaner::{Sha256Policy, SingleFileCleaner};
use super::remote_client_interface::create_remote_client;
use super::shard_interface::SessionShardInterface;
use crate::deduplication::constants::{MAX_XORB_BYTES, MAX_XORB_CHUNKS};
use crate::deduplication::{DataAggregator, DeduplicationMetrics, RawXorbData};
use crate::error::{DataError, Result};
use crate::progress_tracking::upload_tracking::{CompletionTracker, FileXorbDependency};
use crate::progress_tracking::{GroupProgressReport, ItemProgressReport, UploadGroupProgress};

/// Whether successful writes through the supplied client establish remote shard availability.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum UploadShardCachePolicy {
    /// Writes reach the remote CAS: export uploaded shards to the shared shard cache, and record uploaded xorbs so
    /// later sessions for the same endpoint can resume against them.
    #[default]
    Populate,
    /// Writes don't establish remote availability, for example with a local staging client: leave both the shared
    /// shard cache and the xorb resume records untouched.
    Skip,
}

/// Additional deduplication source whose xorb dependencies are already persisted.
/// Matches require no transfer by this upload session. The caller owns their lifetime
/// and any later transfer to a remote service.
#[cfg_attr(not(target_family = "wasm"), async_trait::async_trait)]
#[cfg_attr(target_family = "wasm", async_trait::async_trait(?Send))]
pub trait DeduplicationSource: Send + Sync {
    async fn query(&self, hashes: &[MerkleHash]) -> Result<Option<(usize, FileDataSequenceEntry)>>;
}

/// One spawned task's independent abort handle plus its completion flag: a
/// long upload retains handles for live tasks only (both halves are cheap),
/// and a teardown never revisits finished work. The flag is set by a guard
/// inside the task body — on completion, cancellation and unwind alike — and
/// is portable across the native and wasm task types.
struct TaskHandle {
    abort: tokio::task::AbortHandle,
    finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Sets the task's completion flag when the task body ends, whatever the
/// outcome.
struct FinishedOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for FinishedOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// HF Drive patch (see `vendor/xet-core/README.md`): the session's block
/// (xorb) upload task set with an admission gate, a producer cancellation
/// signal and a completion barrier.
///
/// - **Admission gate**: once closed, new block uploads are refused under the
///   same lock that spawns them, so a dedup worker racing a drain can never
///   add work past it.
/// - **Completion barrier**: `running` counts spawned-and-unfinished block
///   uploads *and* their producers (a guard drops the count when the task
///   future ends — completed or cancelled). Completed-but-unreaped tasks stay
///   in the `JoinSet` for their results but never count as running.
/// - The `tasks` lock guards only spawn/abort/reap critical sections and is
///   never held across an await: a drain cannot deadlock `checkpoint`, and
///   nothing is ever taken out of reach of a concurrent abort.
pub(crate) struct XorbUploadSet {
    tasks: Mutex<JoinSet<Result<()>>>,
    /// Cancellation for the producers (dedup workers) feeding the set.
    cancel: tokio::sync::watch::Sender<bool>,
    /// Spawned-and-unfinished block uploads and producers.
    running: AtomicU64,
    /// Once set, new block uploads are refused (a drain is in progress).
    closed: AtomicBool,
    /// Wakes barrier waiters whenever `running` drops.
    idle: tokio::sync::Notify,
    /// Wakes admission waiters the moment a terminal failure is recorded.
    failure: tokio::sync::Notify,
    /// The retained terminal failure of the set — the original **classified**
    /// error, never a re-wrapped message: an auth failure or a 429 stays
    /// itself for every waiter instead of degrading into a generic task
    /// error. Independent of which waiter reaps the handles: a cancelled or
    /// failed set stays failed for every later join, so a concurrent
    /// checkpoint can never report success for uploads that failed or never
    /// completed.
    terminal: std::sync::Mutex<Option<Arc<DataError>>>,
    /// Independent abort handles for the live tasks (finished ones are
    /// reaped out, so a long upload never retains the historical set): a
    /// drain can stop the tasks without taking the task lock (so joining can
    /// never deadlock against a caller's finalizer polling an admission) and
    /// while a join is in progress.
    aborts: std::sync::Mutex<Vec<TaskHandle>>,
}

/// A cancellation wait that drops the watch read guard **before** it
/// completes: the guard must never escape the future, or a cancellation
/// branch that drops its sibling work can deadlock the destructor signalling
/// the same watch — its `send_replace` needs the write lock the escaped
/// guard still holds.
pub(crate) async fn await_cancellation(receiver: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = receiver.wait_for(|stop| *stop).await;
}

/// Counts one live block upload or producer against the set's barrier.
pub(crate) struct RunningGuard(Arc<XorbUploadSet>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::AcqRel);
        self.0.idle.notify_waiters();
    }
}

impl XorbUploadSet {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(JoinSet::new()),
            cancel: tokio::sync::watch::channel(false).0,
            running: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            idle: tokio::sync::Notify::new(),
            failure: tokio::sync::Notify::new(),
            terminal: std::sync::Mutex::new(None),
            aborts: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Retain the set's terminal failure (first one wins) in its original
    /// classification. Admission closes **first** and the cancellation watch
    /// fires immediately: a concurrent spawn can never slip past the
    /// publication, a permit waiter learns at once, and every running worker
    /// observes the cancellation as soon as the cause is retained (not only
    /// when a drain gets around to it). Callers that already hold the task
    /// lock use [`Self::record_failure_locked`].
    async fn record_failure(&self, error: Arc<DataError>) {
        let _tasks = self.tasks.lock().await;
        self.record_failure_locked(error);
    }

    /// [`Self::record_failure`] for callers already holding the task lock —
    /// the publication is serialized with admission by that lock.
    fn record_failure_locked(&self, error: Arc<DataError>) {
        self.closed.store(true, Ordering::Release);
        {
            let mut terminal = self.terminal.lock().unwrap();
            if terminal.is_none() {
                *terminal = Some(error);
            }
        }
        self.cancel.send_replace(true);
        self.failure.notify_waiters();
    }

    /// The retained terminal outcome — a transparent wrapper over the
    /// original error: identical display and classification for every
    /// waiter, whichever one reaped the handles.
    pub(crate) fn terminal_result(&self) -> Result<()> {
        match self.terminal.lock().unwrap().clone() {
            Some(error) => Err(DataError::Retained(error)),
            None => Ok(()),
        }
    }

    /// The retained cause, when one has been recorded: the cancellation
    /// branches return it instead of a generic cancellation error, so a
    /// failure that triggered the cancellation keeps its classification
    /// instead of degrading into transport noise.
    pub(crate) fn retained_cause(&self) -> Option<DataError> {
        self.terminal.lock().unwrap().clone().map(DataError::Retained)
    }

    /// Completes once the set has recorded a terminal failure — used to
    /// interrupt a pending admission instead of waiting forever on a stalled
    /// sibling while a published error sits unobserved.
    pub(crate) async fn first_failure(&self) {
        loop {
            let notified = self.failure.notified();
            if self.terminal.lock().unwrap().is_some() {
                return;
            }
            notified.await;
        }
    }

    /// Cancel and await every remaining task: one task's error makes the
    /// whole upload impossible, so no sibling may keep running (or hold a
    /// permit) on it. The aborts go through the independent handles — they
    /// work even while a join is in progress or after the `JoinSet` was
    /// taken — and the joining happens outside the task lock.
    pub(crate) async fn drain_siblings(&self) {
        self.cancel.send_replace(true);
        self.closed.store(true, Ordering::Release);
        self.abort_handles();
        self.wait_drained().await;
        let mut tasks = self.tasks.lock().await;
        self.reap_finished_locked(&mut tasks);
    }

    /// Abort every spawned task through its independent handle: no task
    /// lock, no runtime context, safe from `Drop`.
    fn abort_handles(&self) {
        let mut aborts = self.aborts.lock().unwrap();
        // Independent abort handles are retained for live tasks only: a long
        // upload must not accumulate the historical set, and a teardown must
        // not revisit finished work.
        aborts.retain(|entry| !entry.finished.load(Ordering::Acquire));
        for entry in aborts.iter() {
            entry.abort.abort();
        }
    }

    /// Spawn one block upload; refused once admission is closed. The task
    /// counts against the barrier until its future ends. The `Send` bound is
    /// the platform's own: native tasks are `Send`, wasm futures `?Send`.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) async fn spawn(
        self: &Arc<Self>,
        work: impl Future<Output = Result<()>> + Send + 'static,
    ) -> bool {
        let mut tasks = self.tasks.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.running.fetch_add(1, Ordering::AcqRel);
        let guard = RunningGuard(self.clone());
        let set = self.clone();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_finished = finished.clone();
        let handle = tasks.spawn(async move {
            let _guard = guard;
            let _finished = FinishedOnDrop(task_finished);
            // HF Drive patch: the first failure is signalled at task
            // *completion* — before any waiter reaps the handle — so a
            // pending admission can be interrupted immediately, and the
            // error travels as a transparent `Retained` wrapper: every
            // waiter observes the original classification, never a lossy
            // re-wrap.
            match work.await {
                Ok(()) => Ok(()),
                Err(error) => {
                    let retained = std::sync::Arc::new(error);
                    set.record_failure(retained.clone()).await;
                    Err(DataError::Retained(retained))
                }
            }
        });

        {
            // Live tasks only (see `abort_handles`).
            let mut aborts = self.aborts.lock().unwrap();
            aborts.retain(|entry| !entry.finished.load(Ordering::Acquire));
            aborts.push(TaskHandle {
                abort: handle,
                finished,
            });
        }
        true
    }

    #[cfg(target_family = "wasm")]
    pub(crate) async fn spawn(
        self: &Arc<Self>,
        work: impl Future<Output = Result<()>> + 'static,
    ) -> bool {
        let mut tasks = self.tasks.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.running.fetch_add(1, Ordering::AcqRel);
        let guard = RunningGuard(self.clone());
        let set = self.clone();
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task_finished = finished.clone();
        let handle = tasks.spawn(async move {
            let _guard = guard;
            let _finished = FinishedOnDrop(task_finished);
            // HF Drive patch: the first failure is signalled at task
            // *completion* — before any waiter reaps the handle — so a
            // pending admission can be interrupted immediately, and the
            // error travels as a transparent `Retained` wrapper: every
            // waiter observes the original classification, never a lossy
            // re-wrap.
            match work.await {
                Ok(()) => Ok(()),
                Err(error) => {
                    let retained = std::sync::Arc::new(error);
                    set.record_failure(retained.clone()).await;
                    Err(DataError::Retained(retained))
                }
            }
        });

        {
            // Live tasks only (see `abort_handles`).
            let mut aborts = self.aborts.lock().unwrap();
            aborts.retain(|entry| !entry.finished.load(Ordering::Acquire));
            aborts.push(TaskHandle {
                abort: handle,
                finished,
            });
        }
        true
    }

    /// Count one producer (dedup worker) against the barrier and hand back
    /// its cancellation receiver: a drain cancels producers and waits for
    /// them like it waits for the block uploads. Registration is refused
    /// (`None`) once admission is closed — checked under the same lock that
    /// spawns, so a producer can never join a drained set, and the receiver
    /// is a persistent signal (`wait_for`, not `changed`): a worker that
    /// subscribes after the cancellation was sent still observes it.
    pub(crate) async fn producer(
        self: &Arc<Self>,
    ) -> Option<(tokio::sync::watch::Receiver<bool>, RunningGuard)> {
        let _tasks = self.tasks.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        self.running.fetch_add(1, Ordering::AcqRel);
        Some((self.cancel.subscribe(), RunningGuard(self.clone())))
    }

    /// Reap finished results in place, preserving the first task error in
    /// its **original classification**. On the first error the siblings are
    /// cancelled and drained before the error returns — one task's error
    /// makes the whole upload impossible.
    /// Reap every finished task's result in place — the task lock is held
    /// by the caller and is never held across an await — preserving the
    /// first task error in its **original classification**. The pending
    /// results stay owned by the session's set; nothing is ever taken out of
    /// reach of a concurrent join or abort. Returns whether this call
    /// recorded a failure.
    fn reap_finished_locked(&self, tasks: &mut JoinSet<Result<()>>) -> bool {
        while let Some(result) = tasks.try_join_next() {
            let error = match result {
                Ok(Ok(())) => continue,
                Ok(Err(DataError::Retained(inner))) => inner,
                Ok(Err(other)) => std::sync::Arc::new(other),
                Err(join_error) => {
                    std::sync::Arc::new(DataError::UploadTaskError(join_error.to_string()))
                }
            };
            self.record_failure_locked(error);
            return true;
        }
        false
    }

    async fn reap_strict(self: &Arc<Self>) -> Result<()> {
        {
            let mut tasks = self.tasks.lock().await;
            if self.reap_finished_locked(&mut tasks) {
                // Every waiter observes the FIRST recorded cause: the order
                // in which results happen to be reaped never changes which
                // error classifies the failed upload.
                drop(tasks);
                self.drain_siblings().await;
                return self.terminal_result();
            }
        }
        self.terminal_result()
    }

    /// The completion barrier: wait until every counted task has finished.
    async fn wait_drained(&self) {
        loop {
            let idle = self.idle.notified();
            if self.running.load(Ordering::Acquire) == 0 {
                return;
            }
            idle.await;
        }
    }

    /// Join every task's **actual** result in place, preserving the first
    /// task error in its **original classification** (an auth failure or a
    /// 429 never degrades into a generic task error). The pending tasks and
    /// their outcome stay owned by the session: a concurrent checkpoint can
    /// never join an empty set and report success while uploads still run,
    /// and dropping a joiner neither aborts the upload nor loses its
    /// outcome. The task lock guards only the await-free reaps; the wait
    /// itself is the shared completion barrier, so joining never depends on
    /// further polls of a caller's finalizer, and concurrent aborts still
    /// reach the tasks through their independent handles.
    pub(crate) async fn join_all(&self) -> Result<()> {
        // Reap whatever has already finished in place. The pending tasks and
        // their outcome stay owned by the session — nothing is ever taken out
        // of the set — so a concurrent checkpoint or finalizer can never
        // observe an empty set and report success while block uploads still
        // run, and dropping a joiner neither aborts the upload nor loses its
        // terminal outcome.
        {
            let mut tasks = self.tasks.lock().await;
            if self.reap_finished_locked(&mut tasks) {
                drop(tasks);
                self.cancel.send_replace(true);
                self.abort_handles();
            }
        }
        // The shared completion barrier covers this caller's tasks and every
        // task another caller is reaping: "nothing left to reap" is never
        // success until the counted work has actually finished.
        self.wait_drained().await;
        {
            let mut tasks = self.tasks.lock().await;
            self.reap_finished_locked(&mut tasks);
        }
        self.terminal_result()
    }

    /// Cancel the producers and abort every block upload, then **wait** for
    /// them all to actually terminate before returning. The cancellation is
    /// `send_replace`d — it stores the flag even with no receiver yet, so a
    /// worker that passed admission but has not subscribed still sees it —
    /// and the cancellation is retained as the set's terminal outcome. The
    /// aborts go through the independent handles and the joining happens
    /// outside the task lock: a caller's finalizer polling an admission can
    /// never deadlock against the drain.
    pub(crate) async fn abort_and_drain(self: &Arc<Self>) {
        self.record_failure(std::sync::Arc::new(DataError::UploadTaskError(
            "uploads cancelled before all of them completed".to_owned(),
        )))
        .await;
        self.cancel.send_replace(true);
        self.abort_handles();
        self.wait_drained().await;
        let mut tasks = self.tasks.lock().await;
        self.reap_finished_locked(&mut tasks);
    }

    /// Synchronous best effort for `Drop`: close admission, cancel the
    /// producers and abort the block uploads through their independent
    /// handles — no task lock, so no contention hole: every body also
    /// observes the persistent cancellation. The unserialized publication is
    /// safe because admission closes first and every spawn rechecks the
    /// terminal after admission.
    pub(crate) fn abort_now(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.send_replace(true);
        self.record_failure_locked(std::sync::Arc::new(DataError::UploadTaskError(
            "uploads cancelled before all of them completed".to_owned(),
        )));
        self.abort_handles();
    }

    /// Close admission and wait for every block upload to finish normally,
    /// preserving the first task error (the finalizer's join). Admission
    /// closes under the task lock so a producer can never register past it.
    async fn close_and_join(self: &Arc<Self>) -> Result<()> {
        {
            let _tasks = self.tasks.lock().await;
            self.closed.store(true, Ordering::Release);
        }
        self.join_all().await
    }

    /// Join everything currently in flight without changing admission (the
    /// mid-session checkpoint: `add_data` may continue afterwards).
    async fn join_pending(self: &Arc<Self>) -> Result<()> {
        self.join_all().await
    }

    /// Block uploads (or producers) still running. Completed-but-unreaped
    /// tasks never count.
    pub(crate) fn inflight(&self) -> bool {
        self.running.load(Ordering::Acquire) > 0
    }

    /// The cancellation signal for producers and finalizer-local work —
    /// reachable throughout finalization.
    pub(crate) fn cancellation(&self) -> tokio::sync::watch::Receiver<bool> {
        self.cancel.subscribe()
    }
}

/// Manages the translation of files between the
/// MerkleDB / pointer file format and the materialized version.
///
/// This class handles the clean operations.  It's meant to be a single atomic session
/// that succeeds or fails as a unit;  i.e. all files get uploaded on finalization, and all shards
/// and xorbs needed to reconstruct those files are properly uploaded and registered.
pub struct FileUploadSession {
    pub(crate) ctx: XetContext,
    pub(crate) client: Arc<dyn Client>,
    pub(crate) shard_interface: SessionShardInterface,
    pub(crate) dedup_source: Option<Arc<dyn DeduplicationSource>>,

    /// Tracking upload completion between xorbs and files.
    pub(crate) completion_tracker: Arc<CompletionTracker>,

    /// Deduplicated data shared across files.
    current_session_data: Mutex<DataAggregator>,

    /// Metrics for deduplication
    deduplication_metrics: Mutex<DeduplicationMetrics>,

    /// Internal worker
    xorb_upload_tasks: Arc<XorbUploadSet>,

    /// Set to true after finalize() has been called.
    finalized: AtomicBool,

    /// Session start, for the telemetry `duration_ms` and `ingest_ms`.
    #[cfg(not(target_family = "wasm"))]
    started_at: std::time::Instant,
}

// Constructors
impl FileUploadSession {
    pub async fn new(config: Arc<TranslatorConfig>) -> Result<Arc<FileUploadSession>> {
        FileUploadSession::new_impl(config, false).await
    }

    pub async fn dry_run(config: Arc<TranslatorConfig>) -> Result<Arc<FileUploadSession>> {
        FileUploadSession::new_impl(config, true).await
    }

    async fn new_impl(config: Arc<TranslatorConfig>, dry_run: bool) -> Result<Arc<FileUploadSession>> {
        let ctx = config.ctx.clone();
        let session_id = config
            .session
            .session_id
            .as_ref()
            .map(Cow::Borrowed)
            .unwrap_or_else(|| Cow::Owned(UniqueId::new().to_string()));

        let progress = UploadGroupProgress::with_speed_config(
            ctx.config.data.progress_update_speed_sampling_window,
            ctx.config.data.progress_update_speed_min_observations,
        );
        let completion_tracker = Arc::new(CompletionTracker::new(progress));

        let client = create_remote_client(&config, &session_id, dry_run).await?;

        Self::with_client(
            config,
            client,
            dry_run,
            completion_tracker,
            None,
            #[cfg(not(target_family = "wasm"))]
            UploadShardCachePolicy::Populate,
        )
        .await
    }

    /// Creates a session with a custom transfer client and optional additional dedup source.
    /// Use `Skip` when successful client writes do not establish remote availability.
    #[cfg(not(target_family = "wasm"))]
    pub async fn new_with_client(
        config: Arc<TranslatorConfig>,
        client: Arc<dyn Client>,
        dedup_source: Option<Arc<dyn DeduplicationSource>>,
        cache_policy: UploadShardCachePolicy,
    ) -> Result<Arc<Self>> {
        let progress = UploadGroupProgress::with_speed_config(
            config.ctx.config.data.progress_update_speed_sampling_window,
            config.ctx.config.data.progress_update_speed_min_observations,
        );
        Self::with_client(config, client, false, Arc::new(CompletionTracker::new(progress)), dedup_source, cache_policy)
            .await
    }

    async fn with_client(
        config: Arc<TranslatorConfig>,
        client: Arc<dyn Client>,
        dry_run: bool,
        completion_tracker: Arc<CompletionTracker>,
        dedup_source: Option<Arc<dyn DeduplicationSource>>,
        #[cfg(not(target_family = "wasm"))] cache_policy: UploadShardCachePolicy,
    ) -> Result<Arc<Self>> {
        let ctx = config.ctx.clone();
        #[cfg(target_family = "wasm")]
        let shard_interface = SessionShardInterface::new(&ctx, config.clone(), client.clone(), dry_run).await?;

        #[cfg(not(target_family = "wasm"))]
        let shard_interface = SessionShardInterface::new(
            &ctx,
            config.clone(),
            client.clone(),
            completion_tracker.clone(),
            dry_run,
            cache_policy,
        )
        .await?;

        let session = Arc::new(Self {
            ctx,
            shard_interface,
            dedup_source,
            client,
            completion_tracker,
            current_session_data: Mutex::new(DataAggregator::default()),
            deduplication_metrics: Mutex::new(DeduplicationMetrics::default()),
            xorb_upload_tasks: XorbUploadSet::new(),
            finalized: AtomicBool::new(false),
            #[cfg(not(target_family = "wasm"))]
            started_at: std::time::Instant::now(),
        });

        // Only fires if this transfer outlives `heartbeat_after`; short ones never emit one.
        #[cfg(not(target_family = "wasm"))]
        crate::telemetry::start_upload_heartbeat(&session.ctx.clone(), &session);

        Ok(session)
    }

    #[cfg(not(target_family = "wasm"))]
    pub async fn upload_files(
        self: &Arc<Self>,
        files_and_sha256: impl IntoIterator<Item = (impl AsRef<Path>, Sha256Policy)> + Send,
    ) -> Result<Vec<XetFileInfo>> {
        self.check_not_finalized()?;
        let mut cleaning_tasks: Vec<JoinHandle<_>> = vec![];

        for (f, sha256) in files_and_sha256.into_iter() {
            let file_path = f.as_ref().to_owned();
            let file_name: Arc<str> = Arc::from(file_path.to_string_lossy());

            let file_size = std::fs::metadata(&file_path)?.len();

            let file_id =
                self.completion_tracker
                    .register_new_file(UniqueId::new(), file_name.clone(), Some(file_size));

            let ingestion_concurrency_limiter = self.ctx.common.file_ingestion_semaphore.clone();
            let ingestion_block_size = *self.ctx.config.data.ingestion_block_size;
            let session = self.clone();

            cleaning_tasks.push(tokio::spawn(async move {
                // Enable tracing to record this file's ingestion speed.
                let span = info_span!(
                    "clean_file_task",
                    "file.name" = file_name.to_string(),
                    "file.len" = file_size,
                    "file.new_bytes" = tracing::field::Empty,
                    "file.deduped_bytes" = tracing::field::Empty,
                    "file.defrag_prevented_dedup_bytes" = tracing::field::Empty,
                    "file.new_chunks" = tracing::field::Empty,
                    "file.deduped_chunks" = tracing::field::Empty,
                    "file.defrag_prevented_dedup_chunks" = tracing::field::Empty,
                );
                // First, get a permit to process this file.
                let _processing_permit = ingestion_concurrency_limiter.acquire().await?;

                async move {
                    let mut reader = File::open(&file_path)?;

                    // Start the clean process for each file.
                    let mut cleaner = SingleFileCleaner::new(Some(file_name), file_id, sha256, session);
                    let mut bytes_read = 0;

                    while bytes_read < file_size {
                        // Allocate a block of bytes, read into it.
                        let bytes_left = file_size - bytes_read;
                        let n_bytes_read = ingestion_block_size.min(bytes_left) as usize;

                        // Read in the data here; we are assuming the file doesn't change size
                        // on the disk while we are reading it.

                        // We allocate the buffer anew on each loop as it's converted without copying
                        // to a Bytes object, and thus we avoid further copies downstream.  We also
                        // guarantee that the buffer is filled completely with the read_exact. Therefore,
                        // we can use an unsafe trick here to allocate the vector without initializing it
                        // to a specific value and avoid that clearing.
                        let mut buffer = Vec::with_capacity(n_bytes_read);
                        #[allow(clippy::uninit_vec)]
                        unsafe {
                            buffer.set_len(n_bytes_read);
                        }

                        // Read it in.
                        reader.read_exact(&mut buffer)?;

                        bytes_read += buffer.len() as u64;

                        cleaner.add_data_from_bytes(Bytes::from(buffer)).await?;
                    }

                    // Finish and return the result.
                    let (xfi, metrics) = cleaner.finish().await?;

                    // Record dedup information.
                    let span = Span::current();
                    span.record("file.new_bytes", metrics.new_bytes);
                    span.record("file.deduped_bytes", metrics.deduped_bytes);
                    span.record("file.defrag_prevented_dedup_bytes", metrics.defrag_prevented_dedup_bytes);
                    span.record("file.new_chunks", metrics.new_chunks);
                    span.record("file.deduped_chunks", metrics.deduped_chunks);
                    span.record("file.defrag_prevented_dedup_chunks", metrics.defrag_prevented_dedup_chunks);

                    Result::Ok(xfi)
                }
                .instrument(span)
                .await
            }));
        }

        // Join all the cleaning tasks.
        let mut ret = Vec::with_capacity(cleaning_tasks.len());

        for task in cleaning_tasks {
            ret.push(task.await??);
        }

        Ok(ret)
    }

    /// Start to clean one file. When cleaning multiple files, each file should
    /// be associated with one Cleaner. This allows to launch multiple clean task
    /// simultaneously.
    ///
    /// The caller is responsible for memory usage management, the parameter "buffer_size"
    /// indicates the maximum number of Vec<u8> in the internal buffer.
    ///
    /// If a sha256 is provided via [`Sha256Policy::Provided`], the value will be directly
    /// used in shard upload to avoid redundant computation. [`Sha256Policy::Skip`] skips
    /// SHA-256 computation entirely and no metadata_ext is included in the shard.
    pub fn start_clean(
        self: &Arc<Self>,
        tracking_name: Option<Arc<str>>,
        size: Option<u64>,
        sha256: Sha256Policy,
    ) -> Result<(UniqueId, SingleFileCleaner)> {
        self.check_not_finalized()?;
        let id = UniqueId::new();
        let cleaner = self.start_clean_with_id(id, tracking_name, size, sha256);
        Ok((id, cleaner))
    }

    fn start_clean_with_id(
        self: &Arc<Self>,
        id: UniqueId,
        tracking_name: Option<Arc<str>>,
        size: Option<u64>,
        sha256: Sha256Policy,
    ) -> SingleFileCleaner {
        let file_id = self
            .completion_tracker
            .register_new_file(id, tracking_name.clone().unwrap_or_default(), size);
        SingleFileCleaner::new(tracking_name, file_id, sha256, self.clone())
    }

    /// Spawns a task that reads `file_path` and uploads it.
    ///
    /// Returns the tracking ID and a join handle for the spawned task.
    #[cfg(not(target_family = "wasm"))]
    pub async fn spawn_upload_from_path(
        self: &Arc<Self>,
        file_path: PathBuf,
        sha256: Sha256Policy,
    ) -> Result<(UniqueId, JoinHandle<Result<(XetFileInfo, DeduplicationMetrics)>>)> {
        self.check_not_finalized()?;
        let file_size = std::fs::metadata(&file_path)?.len();
        let tracking_name: Arc<str> = Arc::from(file_path.to_string_lossy().as_ref());
        let (id, cleaner) = self.start_clean(Some(tracking_name), Some(file_size), sha256)?;

        let session = self.clone();
        let runtime = self.ctx.runtime.clone();
        let semaphore = self.ctx.common.file_ingestion_semaphore.clone();
        let handle = runtime.spawn(async move {
            let _permit = semaphore.acquire().await?;
            Self::feed_file_to_cleaner(&session, cleaner, &file_path).await
        });

        Ok((id, handle))
    }

    /// Spawns a task that uploads `bytes` as a single file.
    ///
    /// Returns the tracking ID and a join handle for the spawned task.
    pub async fn spawn_upload_bytes(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        sha256: Sha256Policy,
        tracking_name: Option<Arc<str>>,
    ) -> Result<(UniqueId, JoinHandle<Result<(XetFileInfo, DeduplicationMetrics)>>)> {
        self.check_not_finalized()?;
        let (id, mut cleaner) = self.start_clean(tracking_name, Some(bytes.len() as u64), sha256)?;

        let semaphore = self.ctx.common.file_ingestion_semaphore.clone();
        // Route through XetRuntime on native so the task participates in SIGINT
        // shutdown and FD accounting. On wasm, XetRuntime has no handle (the
        // wasm `XetRuntime::new` stub leaves `handle_ref` empty), so spawn via
        // the `tokio_with_wasm::alias as tokio` shim instead.
        #[cfg(not(target_family = "wasm"))]
        let handle = self.ctx.runtime.spawn(async move {
            let _permit = semaphore.acquire().await?;
            cleaner.add_data(&bytes).await?;
            cleaner.finish().await
        });
        #[cfg(target_family = "wasm")]
        let handle = tokio::task::spawn(async move {
            let _permit = semaphore.acquire().await?;
            cleaner.add_data(&bytes).await?;
            cleaner.finish().await
        });

        Ok((id, handle))
    }

    #[cfg(not(target_family = "wasm"))]
    async fn feed_file_to_cleaner(
        _session: &Arc<Self>,
        mut cleaner: SingleFileCleaner,
        file_path: &Path,
    ) -> Result<(XetFileInfo, DeduplicationMetrics)> {
        let mut reader = File::open(file_path)?;
        let filesize = reader.metadata()?.len();
        let mut buffer = vec![0u8; u64::min(filesize, *_session.ctx.config.data.ingestion_block_size) as usize];

        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            cleaner.add_data(&buffer[..n]).await?;
        }
        cleaner.finish().await
    }

    /// Registers a new xorb for upload, returning true if the xorb was added to the upload queue and false
    /// if it was already in the queue and didn't need to be uploaded again.
    #[instrument(skip_all, name="FileUploadSession::register_new_xorb_for_upload", fields(xorb_len = xorb.num_bytes()))]
    pub(crate) async fn register_new_xorb(
        self: &Arc<Self>,
        xorb: RawXorbData,
        file_dependencies: &[FileXorbDependency],
    ) -> Result<bool> {
        // First check the current xorb upload tasks to see if any can be cleaned up.
        self.xorb_upload_tasks.reap_strict().await?;

        let xorb_hash = xorb.hash();

        // Register that this xorb is part of this session and set up completion tracking.
        //
        // In some circumstances, we can cut to instances of the same xorb, namely when there are two files
        // with the same starting data that get processed simultaneously.  When this happens, we only upload
        // the first one, returning early here.
        let xorb_is_new = self.completion_tracker.register_new_xorb(xorb_hash, xorb.num_bytes() as u64);

        // Make sure we add in all the dependencies.  This should happen after the xorb is registered but before
        // we start the upload.
        self.completion_tracker.register_dependencies(file_dependencies);

        if !xorb_is_new {
            return Ok(false);
        }

        // No need to process an empty xorb.  But check this after the session_xorbs tracker
        // to make sure the reporting is correct.
        if xorb.num_bytes() == 0 {
            self.completion_tracker.register_xorb_upload_completion(xorb_hash);
            return Ok(true);
        }

        // This xorb is in the session upload queue, so other threads can go ahead and dedup against it.
        // No session shard data gets uploaded until all the xorbs have been successfully uploaded, so
        // this is safe.
        let xorb_info = Arc::new(xorb.xorb_info.clone());
        self.shard_interface.add_xorb_block(xorb_info.clone()).await?;

        // Serialize the object; this can be relatively expensive, so run it on a compute thread.
        // XORBs are sent without footer - the server/client reconstructs it from chunk data.
        let runtime = self.ctx.runtime.clone();
        let compression_policy = self.ctx.config.xorb.compression_policy.clone();
        let compression_scheme_retest_interval = self.ctx.config.xorb.compression_scheme_retest_interval;
        let xorb_obj = runtime
            .spawn_blocking(move || {
                SerializedXorbObject::from_xorb(
                    xorb,
                    false,
                    compression_policy.as_str(),
                    compression_scheme_retest_interval,
                )
            })
            .await??;

        let session = self.clone();
        // HF Drive patch: the permit wait races the set's first failure and
        // prefers it — a released permit must never hand a doomed attempt a
        // slot to stall in while the failure sits unobserved.
        let upload_permit = tokio::select! {
            biased;
            () = self.xorb_upload_tasks.first_failure() => {
                return self.xorb_upload_tasks.terminal_result().and(Ok(false));
            }
            result = self.client.acquire_upload_permit() => result?,
        };
        // Recheck the terminal at spawn: a failure recorded while this
        // producer waited must not slip a doomed block into the set.
        self.xorb_upload_tasks.terminal_result()?;
        let cas_prefix = self.ctx.config.data.default_prefix.clone();
        let completion_tracker = self.completion_tracker.clone();
        let xorb_hash = xorb_obj.hash;
        let raw_num_bytes = xorb_obj.raw_num_bytes;
        let progress_callback: ProgressCallback = Arc::new(move |delta, _completed, total| {
            let raw_delta = (delta * raw_num_bytes).checked_div(total).unwrap_or(0);
            if raw_delta > 0 {
                completion_tracker
                    .clone()
                    .register_xorb_upload_progress_background(xorb_hash, raw_delta);
            }
        });

        // HF Drive patch: admission runs through the task set's gate — once
        // a drain closes it, this spawn is refused under the same lock that
        // serializes spawns, so a dedup worker racing the drain can never add
        // a block upload to a draining session. A refusal is a cancellation,
        // never the "already present" answer: that would silently skip the
        // upload while claiming its bytes landed.
        let block_cancel = self.xorb_upload_tasks.cancellation();
        let cause_session = self.clone();
        if !self
            .xorb_upload_tasks
            .spawn(
                async move {
                    let mut cancelled = block_cancel;
                    tokio::select! {
                        // HF Drive patch: a block upload observes the
                        // session's persistent cancellation, so a drop-only
                        // teardown (no later drain) still stops a throttled
                        // upload instead of letting it run on. The wait
                        // drops its watch guard before completing, so the
                        // destructor can signal the same watch. A
                        // cancellation caused by a sibling's failure reports
                        // that failure's classification, never generic
                        // transport noise.
                        _ = await_cancellation(&mut cancelled) => Err(cause_session
                            .retained_upload_failure()
                            .unwrap_or_else(|| DataError::UploadTaskError(
                                "block upload cancelled by the session teardown".to_owned(),
                            ))),
                        result = async move {
                            let n_bytes_transmitted = session
                                .client
                                .upload_xorb(&cas_prefix, xorb_obj, Some(progress_callback), upload_permit)
                                .await?;

                            // Register that the xorb has been uploaded.
                            session.completion_tracker.register_xorb_upload_completion(xorb_hash);

                            // Record the number of bytes uploaded.
                            session.deduplication_metrics.lock().await.xorb_bytes_uploaded += n_bytes_transmitted;

                            // Add this as a completed cas block so that future sessions can resume quickly.
                            session.shard_interface.add_uploaded_xorb_block(xorb_info).await?;

                            Ok(())
                        } => result,
                    }
                }
                .instrument(info_span!("FileUploadSession::upload_xorb_task", xorb.hash = xorb_hash.hex())),
            )
            .await
        {
            // Refused admission reports the retained cause when one exists:
            // a 429/auth rejection that closed the set classifies the
            // refusal, and only a bare cancellation stays generic.
            return Err(self
                .retained_upload_failure()
                .unwrap_or_else(|| DataError::UploadTaskError(
                    "session cancelled before the block upload was queued".to_owned(),
                )));
        }

        Ok(true)
    }

    /// Meant to be called by the finalize() method of the SingleFileCleaner
    #[instrument(skip_all, name="FileUploadSession::register_single_file_clean_completion", fields(num_bytes = file_data.num_bytes(), num_chunks = file_data.num_chunks()))]
    pub(crate) async fn register_single_file_clean_completion(
        self: &Arc<Self>,
        mut file_data: DataAggregator,
        dedup_metrics: &DeduplicationMetrics,
    ) -> Result<()> {
        // Merge in the remaining file data; uploading a new xorb if need be.
        {
            let mut current_session_data = self.current_session_data.lock().await;

            #[cfg(feature = "simulation")]
            let xorb_cut_bytes = self
                .ctx
                .config
                .xorb
                .simulation_max_bytes
                .map(|bs| bs.as_u64().min(*MAX_XORB_BYTES as u64) as usize)
                .unwrap_or(*MAX_XORB_BYTES);
            #[cfg(not(feature = "simulation"))]
            let xorb_cut_bytes = *MAX_XORB_BYTES;
            #[cfg(feature = "simulation")]
            let xorb_cut_chunks = self
                .ctx
                .config
                .xorb
                .simulation_max_chunks
                .unwrap_or(*MAX_XORB_CHUNKS)
                .min(*MAX_XORB_CHUNKS);
            #[cfg(not(feature = "simulation"))]
            let xorb_cut_chunks = *MAX_XORB_CHUNKS;

            // Do we need to cut one of these to a xorb?
            if current_session_data.num_bytes() + file_data.num_bytes() > xorb_cut_bytes
                || current_session_data.num_chunks() + file_data.num_chunks() > xorb_cut_chunks
            {
                // Cut the larger one as a xorb, uploading it and registering the files.
                if current_session_data.num_bytes() > file_data.num_bytes() {
                    swap(&mut *current_session_data, &mut file_data);
                }

                // Now file data is larger
                debug_assert_le!(current_session_data.num_bytes(), file_data.num_bytes());

                // Actually upload this outside the lock
                drop(current_session_data);

                self.process_aggregated_data_as_xorb(file_data).await?;
            } else {
                current_session_data.merge_in(file_data);
            }
        }

        #[cfg(debug_assertions)]
        {
            let current_session_data = self.current_session_data.lock().await;
            debug_assert_le!(current_session_data.num_bytes(), *MAX_XORB_BYTES);
            debug_assert_le!(current_session_data.num_chunks(), *MAX_XORB_CHUNKS);
        }

        // Now, aggregate the new dedup metrics.
        self.deduplication_metrics.lock().await.merge_in(dedup_metrics);

        Ok(())
    }

    /// Like `register_single_file_clean_completion`, but does NOT register the MDBFileInfo
    /// in the session shard. Returns the finalized MDBFileInfo instead.
    /// Used by composition flows where only the final composed file should appear in the shard.
    pub(crate) async fn register_single_file_clean_completion_detached(
        self: &Arc<Self>,
        file_data: DataAggregator,
        dedup_metrics: &DeduplicationMetrics,
    ) -> Result<MDBFileInfo> {
        // Always cut a dedicated xorb for detached files. This avoids mixing with other
        // files in current_session_data whose MDBFileInfo must still be registered.
        let file_infos = self.process_aggregated_data_as_xorb_detached(file_data).await?;

        self.deduplication_metrics.lock().await.merge_in(dedup_metrics);

        debug_assert_eq!(file_infos.len(), 1);
        file_infos
            .into_iter()
            .next()
            .ok_or_else(|| DataError::InternalError("detached completion produced no file info".into()))
    }

    /// Process the aggregated data, uploading the data as a xorb and registering the files
    async fn process_aggregated_data_as_xorb(self: &Arc<Self>, data_agg: DataAggregator) -> Result<()> {
        self.process_aggregated_data_as_xorb_impl(data_agg, true).await.map(|_| ())
    }

    /// Upload the xorb data but do NOT register file reconstruction info in the shard.
    /// Returns the finalized MDBFileInfo for each file in the aggregator.
    async fn process_aggregated_data_as_xorb_detached(
        self: &Arc<Self>,
        data_agg: DataAggregator,
    ) -> Result<Vec<MDBFileInfo>> {
        self.process_aggregated_data_as_xorb_impl(data_agg, false).await
    }

    async fn process_aggregated_data_as_xorb_impl(
        self: &Arc<Self>,
        data_agg: DataAggregator,
        register_files: bool,
    ) -> Result<Vec<MDBFileInfo>> {
        let (xorb, new_files) = data_agg.finalize();
        let xorb_hash = xorb.hash();

        debug_assert_le!(xorb.num_bytes(), *MAX_XORB_BYTES);
        debug_assert_le!(xorb.data.len(), *MAX_XORB_CHUNKS);

        let mut new_dependencies = Vec::with_capacity(new_files.len());
        let mut file_infos = Vec::with_capacity(new_files.len());

        for (file_id, fi, bytes_in_xorb) in new_files {
            new_dependencies.push(FileXorbDependency {
                file_id,
                xorb_hash,
                n_bytes: bytes_in_xorb,
                is_external: false,
            });

            if register_files {
                self.shard_interface.add_file_reconstruction_info(fi).await?;
            } else {
                file_infos.push(fi);
            }
        }

        // Register the xorb and start the upload process.
        self.register_new_xorb(xorb, &new_dependencies).await?;

        Ok(file_infos)
    }

    /// Register a xorb dependencies that is given as part of the dedup process.
    pub(crate) fn register_xorb_dependencies(self: &Arc<Self>, xorb_dependencies: &[FileXorbDependency]) {
        self.completion_tracker.register_dependencies(xorb_dependencies);
    }

    /// Finalize everything, then report the outcome as telemetry.
    ///
    /// The telemetry hook lives here rather than in `xet_pkg` because `XetUploadCommit::commit`
    /// returns early on a finalize error - hooking at that layer would silently lose exactly the
    /// failures worth measuring. Reporting is best-effort and cannot fail, so `result` is returned
    /// untouched either way.
    #[instrument(skip_all, name="FileUploadSession::finalize", fields(session.id))]
    async fn finalize_impl(
        self: Arc<Self>,
        return_files: bool,
        #[cfg_attr(target_family = "wasm", allow(unused_variables))] reported_failure: Option<(
            crate::telemetry::Outcome,
            &'static str,
        )>,
    ) -> Result<(DeduplicationMetrics, Vec<MDBFileInfo>, GroupProgressReport)> {
        if self.finalized.swap(true, Ordering::AcqRel) {
            return Err(DataError::InvalidOperation("FileUploadSession already finalized".to_string()));
        }

        #[cfg(not(target_family = "wasm"))]
        let ingest_ms = elapsed_ms(self.started_at);
        #[cfg(not(target_family = "wasm"))]
        let finalize_started = std::time::Instant::now();

        let result = self.clone().finalize_inner(return_files).await;

        #[cfg(not(target_family = "wasm"))]
        {
            // On the error path the dedup metrics were never taken out of the session, so read
            // them back rather than reporting zeros.
            let dedup = match &result {
                Ok((metrics, ..)) => *metrics,
                Err(_) => *self.deduplication_metrics.lock().await,
            };
            crate::telemetry::emit_upload_terminal(
                &self.client,
                &result,
                reported_failure,
                crate::telemetry::UploadSnapshot {
                    progress: &self.report(),
                    dedup: &dedup,
                    n_files: self.n_items() as u64,
                    ingest_ms,
                    finalize_ms: elapsed_ms(finalize_started),
                },
            )
            .await;
        }

        result
    }

    async fn finalize_inner(
        self: Arc<Self>,
        return_files: bool,
    ) -> Result<(DeduplicationMetrics, Vec<MDBFileInfo>, GroupProgressReport)> {
        // Register the remaining xorbs for upload.
        let data_agg = take(&mut *self.current_session_data.lock().await);
        self.process_aggregated_data_as_xorb(data_agg).await?;

        // Finalize the xorb uploads. Must join before snapshotting
        // `deduplication_metrics`: each xorb-upload task records its
        // transmitted-byte count via `self.deduplication_metrics.lock()` only
        // *after* its CAS request resolves. Taking the metric before joining
        // leaves the session with an empty `DeduplicationMetrics` that
        // absorbs (and silently drops) those late writes — manifests on wasm
        // (single-threaded; tasks rarely complete before the `await` above
        // returns) as `xorb_bytes_uploaded == 0`.
        //
        // HF Drive patch: the tasks are joined **in place** behind the
        // completion barrier (nothing is taken out of reach of a concurrent
        // abort) and admission closes first, so no dedup worker can add a
        // block upload past this point.
        self.xorb_upload_tasks.close_and_join().await?;

        let all_file_info = if return_files {
            self.shard_interface.session_file_info_list().await?
        } else {
            Vec::new()
        };

        // Upload and register the current shards in the session, moving them
        // to the cache. HF Drive patch: this finalizer-local work observes
        // the session's cancellation signal too, so a drain that starts
        // during finalization reaches it as well.
        let shard_bytes_uploaded = {
            let mut cancelled = self.xorb_upload_tasks.cancellation();
            tokio::select! {
                _ = await_cancellation(&mut cancelled) => {
                    return Err(self
                        .xorb_upload_tasks
                        .retained_cause()
                        .unwrap_or_else(|| DataError::UploadTaskError(
                            "session cancelled before the shard upload completed".to_owned(),
                        )));
                }
                result = self.shard_interface.upload_and_register_session_shards() => result?,
            }
        };

        // Taken only once both fallible calls above have succeeded, so that a failure in either
        // leaves the metrics in the session for the error path to report. Nothing writes to them
        // after the join above, so taking here captures the same values as taking earlier would.
        let mut metrics = take(&mut *self.deduplication_metrics.lock().await);
        metrics.shard_bytes_uploaded = shard_bytes_uploaded;
        metrics.total_bytes_uploaded = metrics.shard_bytes_uploaded + metrics.xorb_bytes_uploaded;

        #[cfg(debug_assertions)]
        {
            self.completion_tracker.assert_complete();
        }

        let report = self.report();
        Ok((metrics, all_file_info, report))
    }

    // Wait until everything currently in process is completed and uploaded, cutting a xorb for the remaining bit.
    // However, does not clean up the session so add_data can be called again.  Finalize must be called later.
    //
    // Used for testing.  Should be called only after all add_data calls have completed.
    pub async fn checkpoint(self: &Arc<Self>) -> Result<()> {
        // Cut the current data present as a xorb, upload it.
        let data_agg = take(&mut *self.current_session_data.lock().await);
        self.process_aggregated_data_as_xorb(data_agg).await?;

        // Wait for all inflight xorb uploads to complete. HF Drive patch:
        // joined in place behind the same completion barrier (never holding
        // the task lock across an await, so a drain cannot deadlock here).
        self.xorb_upload_tasks.join_pending().await?;

        Ok(())
    }

    /// Register a pre-composed file reconstruction plan (MDBFileInfo) with this session.
    /// Used for append-aware writes where the caller builds the reconstruction plan
    /// from existing segments + newly uploaded segments.
    pub async fn register_composed_file(self: &Arc<Self>, file_info: MDBFileInfo) -> Result<()> {
        self.check_not_finalized()?;
        self.shard_interface.add_file_reconstruction_info(file_info).await
    }

    fn check_not_finalized(&self) -> Result<()> {
        if self.finalized.load(Ordering::Acquire) {
            return Err(DataError::InvalidOperation("FileUploadSession already finalized".to_string()));
        }
        Ok(())
    }

    pub fn client(&self) -> Arc<dyn Client> {
        Arc::clone(&self.client)
    }

    /// A copy of the running dedup metrics, or `None` if a task currently holds the lock.
    ///
    /// Non-blocking on purpose: the callers are the telemetry heartbeat and `Drop`, neither of
    /// which may stall a runtime worker. Contention means a xorb upload is mid-write, in which
    /// case the snapshot would be incomplete anyway - skipping one heartbeat is the right answer.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn dedup_snapshot(&self) -> Option<DeduplicationMetrics> {
        self.deduplication_metrics.try_lock().ok().map(|m| *m)
    }

    pub fn progress(&self) -> &Arc<UploadGroupProgress> {
        self.completion_tracker.progress()
    }

    pub fn report(&self) -> GroupProgressReport {
        self.completion_tracker.progress().report()
    }

    pub fn item_report(&self, id: UniqueId) -> Option<ItemProgressReport> {
        self.completion_tracker.progress().item_report(id)
    }

    pub fn item_reports(&self) -> HashMap<UniqueId, ItemProgressReport> {
        self.completion_tracker.progress().item_reports()
    }

    pub fn n_items(&self) -> usize {
        self.completion_tracker.progress().n_items()
    }

    // ── HF Drive patch (see `vendor/xet-core/README.md`) ─────────────────────
    // Block (xorb) uploads are spawned independently of any file task, so a
    // file-task abort alone leaves them running. These three entry points are
    // the cancellation/quiescence seam HF Drive drives from its upload path.

    /// Abort every in-flight block (xorb) upload, shard upload and producer
    /// without waiting (synchronous best effort for `Drop`); admission
    /// closes so no late spawn joins a torn-down session and every body
    /// observes the persistent cancellation. [`Self::abort_and_drain`] is
    /// the awaiting form.
    pub fn abort_block_uploads(&self) {
        self.xorb_upload_tasks.abort_now();
        self.shard_interface.abort_shard_work_now();
    }

    /// Cancel the producers, abort every in-flight block (xorb) and shard
    /// upload and **wait** for all of them to actually terminate. A failed
    /// upload path runs this before it releases any upload permit, so no
    /// upload write outlives the attempt that spawned it.
    pub async fn abort_and_drain(&self) {
        self.xorb_upload_tasks.abort_and_drain().await;
        self.shard_interface.abort_and_drain_shard_work().await;
    }

    /// Block (xorb) uploads, shard uploads (or their producers) still
    /// running — a session reporting `false` is quiescent: nothing of it is
    /// still writing, even if finished tasks still await reaping.
    pub fn block_uploads_inflight(&self) -> bool {
        self.xorb_upload_tasks.inflight() || self.shard_interface.shard_work_inflight()
    }

    /// HF Drive patch: the retained cause of this upload's failure, if one
    /// has been recorded — the cancellation branches report it, so a failure
    /// that triggered the cancellation keeps its classification.
    pub(crate) fn retained_upload_failure(&self) -> Option<crate::error::DataError> {
        self.xorb_upload_tasks.retained_cause()
    }

    /// HF Drive patch: register a block-upload **producer** (a dedup worker)
    /// against the session's completion barrier and hand back its
    /// cancellation receiver. A drain cancels producers and waits for them
    /// before it declares the session drained; registration is refused once
    /// the session is closed.
    pub(crate) async fn block_upload_producer(
        &self,
    ) -> Option<(tokio::sync::watch::Receiver<bool>, RunningGuard)> {
        self.xorb_upload_tasks.producer().await
    }
    // ── end HF Drive patch ──────────────────────────────────────────────────

    pub async fn finalize(self: Arc<Self>) -> Result<DeduplicationMetrics> {
        Ok(self.finalize_impl(false, None).await?.0)
    }

    pub async fn finalize_with_report(self: Arc<Self>) -> Result<(DeduplicationMetrics, GroupProgressReport)> {
        let (metrics, _file_info, report) = self.finalize_impl(false, None).await?;
        Ok((metrics, report))
    }

    /// Finalizes and reports the transfer as already failed, for a caller holding a failure the
    /// session cannot see.
    ///
    /// `XetUploadCommit` finalizes each file's ingestion before it finalizes the session and
    /// returns that error afterwards, so the session can finalize cleanly for a commit that fails.
    /// Mirrors [`FileDownloadSession::finalize_with`](super::FileDownloadSession::finalize_with).
    /// A failure in this finalize still takes precedence, matching which error the caller returns.
    pub async fn finalize_with(
        self: Arc<Self>,
        outcome: crate::telemetry::Outcome,
        error_class: &'static str,
    ) -> Result<(DeduplicationMetrics, GroupProgressReport)> {
        let (metrics, _file_info, report) = self.finalize_impl(false, Some((outcome, error_class))).await?;
        Ok((metrics, report))
    }

    pub async fn finalize_with_file_info(self: Arc<Self>) -> Result<(DeduplicationMetrics, Vec<MDBFileInfo>)> {
        let (metrics, file_info, _report) = self.finalize_impl(true, None).await?;
        Ok((metrics, file_info))
    }
}

/// Milliseconds since `start`, saturating rather than wrapping.
#[cfg(not(target_family = "wasm"))]
fn elapsed_ms(start: std::time::Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Reports a session that was abandoned without finalizing - an `abort()`, a cancelled task tree,
/// or a panic.
///
/// Detached rather than awaited, because `Drop` is synchronous; delivery is correspondingly less
/// likely, but the alternative is no visibility at all into aborted uploads.
#[cfg(not(target_family = "wasm"))]
impl Drop for FileUploadSession {
    fn drop(&mut self) {
        // HF Drive patch (see `vendor/xet-core/README.md`): abandoning a
        // session cancels its block (xorb) uploads instead of leaving them
        // running past their uploader.
        self.abort_block_uploads();
        if self.finalized.load(Ordering::Acquire) {
            return;
        }
        // Deliberately *not* gated on `tokio::runtime::Handle::try_current()`. The send is spawned
        // on the `XetRuntime`'s own stored handle, not the ambient one, so it does not need to run
        // inside a runtime context - and requiring one silently disabled this path entirely for
        // embedders that release the last `Arc` from a foreign thread.
        //
        // `try_lock` rather than `blocking_lock`: Drop can run on a runtime worker thread, where
        // blocking would stall it. A contended lock here means a task is still writing metrics,
        // in which case the report would be incomplete anyway.
        let dedup = self.deduplication_metrics.try_lock().map(|m| *m).unwrap_or_default();

        crate::telemetry::emit_upload_abandoned(
            &self.client,
            crate::telemetry::UploadSnapshot {
                progress: &self.report(),
                dedup: &dedup,
                n_files: self.n_items() as u64,
                ingest_ms: elapsed_ms(self.started_at),
                finalize_ms: 0,
            },
        );
    }
}

#[cfg(all(test, not(target_family = "wasm")))]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::path::Path;

    use xet_runtime::core::XetContext;

    use crate::processing::{FileDownloadSession, FileUploadSession, XetFileInfo};

    /// HF Drive patch: pending joins and their outcome stay owned by the
    /// session's set. A concurrent joiner can never observe an empty set and
    /// report success while a block upload still runs, and dropping a joiner
    /// (a retained checkpoint future, a cancelled caller) neither aborts the
    /// upload nor loses the terminal outcome.
    #[tokio::test]
    async fn concurrent_joiners_share_pending_work_and_dropping_a_joiner_detaches() {
        let ctx = XetContext::default().unwrap();
        let cas_path = std::env::temp_dir().join(format!("xet-join-share-{}", std::process::id()));
        let upload_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        let set = upload_session.xorb_upload_tasks.clone();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        assert!(
            set.spawn(async move {
                let _ = released.await;
                Ok(())
            })
            .await
        );

        // A retained joiner (like a checkpoint future a caller keeps around).
        let joiner = tokio::spawn({
            let set = set.clone();
            async move { set.join_all().await }
        });

        // A second joiner cannot report success while the upload runs.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), set.join_all())
                .await
                .is_err(),
            "a concurrent joiner must never see an empty set and report success \
             while a block upload still runs"
        );

        // Dropping the retained joiner detaches: the upload keeps running.
        joiner.abort();
        assert!(
            set.inflight(),
            "a dropped joiner never aborts the session's uploads"
        );

        release.send(()).unwrap();
        set.join_all()
            .await
            .expect("the released block upload joins to success");
    }

    /// The terminal outcome is the session's, recorded at task completion —
    /// a joiner that is dropped mid-join can never take the failure with it.
    #[tokio::test]
    async fn a_dropped_joiner_never_loses_the_session_outcome() {
        let ctx = XetContext::default().unwrap();
        let cas_path = std::env::temp_dir().join(format!("xet-join-outcome-{}", std::process::id()));
        let upload_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        let set = upload_session.xorb_upload_tasks.clone();
        assert!(
            set.spawn(async {
                Err(crate::error::DataError::UploadTaskError(
                    "injected block upload failure".to_owned(),
                ))
            })
            .await
        );
        let joiner = tokio::spawn({
            let set = set.clone();
            async move { set.join_all().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        joiner.abort();
        let result = set.join_all().await;
        assert!(
            result.is_err(),
            "the failed upload's outcome stays owned by the session: {result:?}"
        );
    }

    /// HF Drive patch: independent abort handles are retained for live
    /// tasks only — a long upload must not accumulate the historical task
    /// set and a teardown must not revisit finished work.
    #[tokio::test]
    async fn abort_handles_are_retained_for_live_tasks_only() {
        let ctx = XetContext::default().unwrap();
        let cas_path = std::env::temp_dir().join(format!("xet-abort-handles-{}", std::process::id()));
        let upload_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        let set = upload_session.xorb_upload_tasks.clone();
        for _ in 0..3 {
            assert!(set.spawn(async { Ok(()) }).await);
        }
        for _ in 0..200 {
            if !set.inflight() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(!set.inflight());
        // The next push reaps the finished tasks' handles.
        assert!(
            set.spawn(async {
                std::future::pending::<()>().await;
                Ok(())
            })
            .await
        );
        assert!(
            set.aborts.lock().unwrap().len() <= 1,
            "abort handles are retained for live tasks only, got {}",
            set.aborts.lock().unwrap().len()
        );
        set.abort_and_drain().await;
    }

    /// HF Drive patch: `abort_and_drain` cancels the session's independently
    /// spawned block (xorb) uploads and their producers and **joins** them —
    /// cancellation and quiescence of the real task set, proven on the tasks
    /// themselves rather than on a dropped outer future. Admission closes
    /// with the drain, and a finished-but-unreaped task never counts as
    /// running.
    #[tokio::test]
    async fn abort_and_drain_cancels_and_joins_block_uploads() {
        let ctx = XetContext::default().unwrap();
        let cas_path = std::env::temp_dir().join(format!("xet-abort-drain-{}", std::process::id()));
        let upload_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        assert!(!upload_session.block_uploads_inflight());

        // A finished-but-unreaped block upload is not running: quiescence is
        // about live work, never about results still sitting in the set.
        assert!(upload_session.xorb_upload_tasks.spawn(async { Ok(()) }).await);
        for _ in 0..200 {
            if !upload_session.block_uploads_inflight() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            !upload_session.block_uploads_inflight(),
            "a completed task stops counting even before it is reaped"
        );

        // A producer (dedup worker) counts against the barrier and is
        // cancelled and joined by the drain; a live session accepts it.
        let Some((mut cancelled, producer_guard)) = upload_session.block_upload_producer().await
        else {
            panic!("a live session accepts producers");
        };
        let producer_finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = producer_finished.clone();
        let producer_task = tokio::spawn(async move {
            let _guard = producer_guard;
            let _ = cancelled.wait_for(|stop| *stop).await;
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        });

        // Real block-upload tasks that only stop when cancelled.
        for _ in 0..2 {
            assert!(
                upload_session
                    .xorb_upload_tasks
                    .spawn(async {
                        std::future::pending::<()>().await;
                        Ok(())
                    })
                    .await
            );
        }
        assert!(upload_session.block_uploads_inflight());
        upload_session.abort_and_drain().await;
        // Admission closes under the same lock that spawns: a late dedup
        // worker cannot add work to a drained session.
        assert!(!upload_session.xorb_upload_tasks.spawn(async { Ok(()) }).await);
        assert!(
            !upload_session.block_uploads_inflight(),
            "every block upload and producer was cancelled and joined"
        );
        producer_task.await.unwrap();
        assert!(
            producer_finished.load(std::sync::atomic::Ordering::Relaxed),
            "the producer was cancelled and joined before the drain returned"
        );

        // A block error reaches the finalizer through the result join even
        // though the barrier drains first: the guard drops before Tokio
        // publishes the result, and finalization must not proceed past an
        // unpublished error.
        let failing_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        assert!(
            failing_session
                .xorb_upload_tasks
                .spawn(async {
                    Err(crate::error::DataError::UploadTaskError(
                        "block upload failed".to_owned(),
                    ))
                })
                .await
        );
        let outcome = failing_session.xorb_upload_tasks.close_and_join().await;
        assert!(
            matches!(
                &outcome,
                Err(crate::error::DataError::Retained(inner))
                    if matches!(&**inner, crate::error::DataError::UploadTaskError(message) if message == "block upload failed")
            ),
            "the block error must surface at finalization in its own classification, got {outcome:?}"
        );

        // Abort followed by drop — with no yield in between — still
        // terminates the block uploads: the destructor synchronously aborts
        // the sets (a watch-guard deadlock would hang right here) and its
        // stored cancellation is persistent, so a worker that subscribes
        // only after the abort still observes it.
        let drop_session =
            FileUploadSession::new(TranslatorConfig::local_config(&ctx, &cas_path).unwrap().into())
                .await
                .unwrap();
        struct Terminated(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Terminated {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let terminated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let flag = Terminated(terminated.clone());
            assert!(
                drop_session
                    .xorb_upload_tasks
                    .spawn(async move {
                        let _terminated_when_dropped = flag;
                        std::future::pending::<()>().await;
                        Ok(())
                    })
                    .await
            );
        }
        drop_session.abort_block_uploads();
        let mut late_subscriber = drop_session.xorb_upload_tasks.cancellation();
        drop(drop_session);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            crate::processing::file_upload_session::await_cancellation(&mut late_subscriber),
        )
        .await
        .expect("the destructor's stored cancellation reaches a later subscriber");
        for _ in 0..2_000 {
            if terminated.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            terminated.load(std::sync::atomic::Ordering::Relaxed),
            "abort-then-drop without a yield terminated the block upload"
        );
        let _ = std::fs::remove_dir_all(&cas_path);
    }

    /// Cleans (converts) a regular file into a pointer file.
    ///
    /// * `input_path`: path to the original file
    /// * `output_path`: path to write the pointer file
    async fn test_clean_file(cas_path: &Path, input_path: &Path, output_path: &Path) {
        let read_data = read(input_path).unwrap().to_vec();

        let mut pf_out = Box::new(
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(output_path)
                .unwrap(),
        );

        let ctx = XetContext::default().unwrap();
        let upload_session = FileUploadSession::new(TranslatorConfig::local_config(&ctx, cas_path).unwrap().into())
            .await
            .unwrap();

        let (_id, mut cleaner) = upload_session
            .start_clean(Some("test".into()), Some(read_data.len() as u64), Sha256Policy::Compute)
            .unwrap();

        // Read blocks from the source file and hand them to the cleaning handle
        cleaner.add_data(&read_data[..]).await.unwrap();

        let (xet_file_info, _metrics) = cleaner.finish().await.unwrap();
        upload_session.finalize().await.unwrap();

        pf_out
            .write_all(serde_json::to_string(&xet_file_info).unwrap().as_bytes())
            .unwrap();
    }

    /// Smudges (hydrates) a pointer file back into the original data.
    ///
    /// * `pointer_path`: path to the pointer file
    /// * `output_path`: path to write the hydrated/original file
    async fn test_smudge_file(cas_path: &Path, pointer_path: &Path, output_path: &Path) {
        let mut reader = File::open(pointer_path).unwrap();

        let mut input = String::new();
        reader.read_to_string(&mut input).unwrap();

        let xet_file = serde_json::from_str::<XetFileInfo>(&input).unwrap();

        let ctx = XetContext::default().unwrap();
        let config = TranslatorConfig::local_config(&ctx, cas_path).unwrap();
        let session = FileDownloadSession::new(config.into(), None).await.unwrap();

        let (_id, _n_bytes) = session.download_file(&xet_file, output_path).await.unwrap();
    }

    use std::fs::{read, write};

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn test_clean_smudge_round_trip() {
        let temp = tempdir().unwrap();
        let original_data = b"Hello, world!";

        let ctx = XetContext::default().unwrap();

        ctx.runtime
            .bridge_sync(async move {
                let cas_path = temp.path().join("cas");

                // 1. Write an original file in the temp directory
                let original_path = temp.path().join("original.txt");
                write(&original_path, original_data).unwrap();

                // 2. Clean it (convert it to a pointer file)
                let pointer_path = temp.path().join("pointer.txt");
                test_clean_file(&cas_path, &original_path, &pointer_path).await;

                // 3. Smudge it (hydrate the pointer file) to a new file
                let hydrated_path = temp.path().join("hydrated.txt");
                test_smudge_file(&cas_path, &pointer_path, &hydrated_path).await;

                // 4. Verify that the round-tripped file matches the original
                let result_data = read(hydrated_path).unwrap();
                assert_eq!(original_data.to_vec(), result_data);
            })
            .unwrap();
    }

    #[test]
    fn test_clean_skip_sha256_no_metadata_ext() {
        let temp = tempdir().unwrap();
        let data = b"Hello, skip sha256!";

        let ctx = XetContext::default().unwrap();

        ctx.runtime
            .bridge_sync(async move {
                let cas_path = temp.path().join("cas");

                let session_ctx = XetContext::default().unwrap();
                let upload_session =
                    FileUploadSession::new(TranslatorConfig::local_config(&session_ctx, &cas_path).unwrap().into())
                        .await
                        .unwrap();

                let (_id, mut cleaner) = upload_session
                    .start_clean(Some("test".into()), Some(data.len() as u64), Sha256Policy::Skip)
                    .unwrap();
                cleaner.add_data(data).await.unwrap();
                let _ = cleaner.finish().await.unwrap();

                // Verify that the shard has no metadata_ext (no SHA-256).
                let (_metrics, file_infos) = upload_session.finalize_with_file_info().await.unwrap();
                assert_eq!(file_infos.len(), 1);
                assert!(file_infos[0].metadata_ext.is_none(), "Skip should produce no metadata_ext");
            })
            .unwrap();
    }

    /// Dedup source backed by an in-memory shard, standing in for xorbs persisted outside the session.
    struct InMemoryDeduplicationSource(xet_core_structures::metadata_shard::shard_in_memory::MDBInMemoryShard);

    #[async_trait::async_trait]
    impl DeduplicationSource for InMemoryDeduplicationSource {
        async fn query(&self, hashes: &[MerkleHash]) -> Result<Option<(usize, FileDataSequenceEntry)>> {
            Ok(self.0.chunk_hash_dedup_query(hashes))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_dedup_source_matches_are_not_uploaded() -> Result<()> {
        use rand::prelude::*;
        use xet_client::cas_client::MemoryClient;
        use xet_core_structures::metadata_shard::xorb_structs::{
            MDBXorbInfo, XorbChunkSequenceEntry, XorbChunkSequenceHeader,
        };

        use crate::deduplication::Chunker;

        let mut data = vec![0u8; 512 * 1024];
        StdRng::seed_from_u64(7).fill_bytes(&mut data);

        // Describe the whole file as one xorb that exists only in the dedup source.
        let source_xorb_hash = MerkleHash::from([9, 9, 9, 9]);
        let mut chunk_entries = Vec::new();
        let mut offset = 0;
        for chunk in Chunker::default().next_block(&data, true) {
            chunk_entries.push(XorbChunkSequenceEntry::new(chunk.hash, chunk.data.len(), offset));
            offset += chunk.data.len();
        }
        let mut source_shard = xet_core_structures::metadata_shard::shard_in_memory::MDBInMemoryShard::default();
        source_shard.add_xorb_block(Arc::new(MDBXorbInfo {
            metadata: XorbChunkSequenceHeader::new(source_xorb_hash, chunk_entries.len(), data.len()),
            chunks: chunk_entries,
        }))?;

        let ctx = XetContext::from_external(tokio::runtime::Handle::current(), xet_runtime::config::XetConfig::new());
        let dir = tempfile::tempdir()?;
        let session = FileUploadSession::new_with_client(
            Arc::new(TranslatorConfig::memory_config(&ctx, dir.path())?),
            MemoryClient::new(ctx.clone()),
            Some(Arc::new(InMemoryDeduplicationSource(source_shard))),
            UploadShardCachePolicy::Skip,
        )
        .await?;

        let (_id, mut cleaner) =
            session.start_clean(Some("test".into()), Some(data.len() as u64), Sha256Policy::Skip)?;
        cleaner.add_data(&data).await?;
        cleaner.finish().await?;

        let progress = session.clone();
        let (metrics, file_infos) = session.finalize_with_file_info().await?;

        // Every byte is deduped against the source, so no xorb is uploaded.
        assert_eq!(metrics.deduped_bytes, data.len() as u64);
        assert_eq!(metrics.new_bytes, 0);
        assert_eq!(metrics.xorb_bytes_uploaded, 0);

        // The file is reconstructed from the source's xorb.
        assert_eq!(file_infos.len(), 1);
        let segments = &file_infos[0].segments;
        assert!(!segments.is_empty());
        assert!(segments.iter().all(|segment| segment.xorb_hash == source_xorb_hash));

        // Progress completes without waiting for an upload of that xorb.
        let report = progress.report();
        assert_eq!(report.total_bytes, data.len() as u64);
        assert_eq!(report.total_bytes_completed, data.len() as u64);
        Ok(())
    }
}
