//! The single provider-owned database worker thread.
//!
//! All persistence runs here: one thread, one control connection plus lazily
//! opened account connections, and a bounded command queue. Commands are typed
//! at the API boundary — each carries its typed arguments and a typed reply
//! channel — so no caller can submit arbitrary SQL. The worker executes only
//! SQLite statements and in-memory work; it never awaits on network or
//! filesystem operations.

use crate::error::StateError;
use crate::store::Db;
use tokio::sync::{mpsc, oneshot};

pub(crate) const QUEUE_BOUND: usize = 256;

static STATUS_OBSERVATION_REVISION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Allocated by the worker in the same job as the joined status read, before
/// its reply can be delayed by async scheduling.
pub(crate) fn next_status_observation_revision() -> u64 {
    STATUS_OBSERVATION_REVISION
        .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
        .wrapping_add(1)
}

/// Serializes a visibility/config mutation with the final synchronous runtime
/// unpause. The async read acquires its permit only after receiving the worker
/// observation, so a held reply does not block a newer Public mutation: the
/// revision comparison then proves whether that mutation landed in between.
static RUNTIME_RELEASE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());
static RUNTIME_RELEASE_REVISION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn runtime_release() -> &'static tokio::sync::RwLock<()> {
    &RUNTIME_RELEASE
}

pub(crate) fn runtime_release_revision() -> u64 {
    RUNTIME_RELEASE_REVISION.load(std::sync::atomic::Ordering::Acquire)
}

fn note_runtime_release_mutation() {
    RUNTIME_RELEASE_REVISION.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// One logical aggregate reader per account across every `StateStore` opened
/// against the same databases. Status deliberately uses isolated readers for
/// cold targeted and full scans; the queued jobs hold this shared permit while
/// reading and stamping, so even a dropped async reply cannot release it early.
static AGGREGATE_READERS: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::BTreeMap<
            hfdrive_core::ids::AccountKey,
            std::sync::Arc<tokio::sync::Mutex<()>>,
        >,
    >,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::BTreeMap::new()));

pub(crate) fn aggregate_reader(
    account: hfdrive_core::ids::AccountKey,
) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let mut readers = AGGREGATE_READERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    readers
        .entry(account)
        .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// One queued command. `run` receives the worker's `Db` and answers its own
/// typed reply channel; `shutdown` additionally drains the queue and stops the
/// thread after the queued work is done.
pub(crate) struct Job {
    pub(crate) run: Box<dyn FnOnce(&mut Db) + Send + 'static>,
    pub(crate) shutdown: bool,
}

/// A clonable submission handle to the worker's bounded queue.
#[derive(Clone)]
pub(crate) struct Queue {
    tx: mpsc::Sender<Job>,
}

impl Queue {
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.tx.capacity()
    }

    /// Enqueues one command and awaits its typed reply.
    pub(crate) async fn call<T, F>(&self, run: F) -> Result<T, StateError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Db) -> Result<T, StateError> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let job = Job {
            run: Box::new(move |db: &mut Db| {
                let _ = reply_tx.send(run(db));
            }),
            shutdown: false,
        };
        self.tx
            .send(job)
            .await
            .map_err(|_| StateError::WorkerStopped)?;
        reply_rx.await.map_err(|_| StateError::WorkerStopped)?
    }

    /// Runs one visibility/config mutation under the release write permit and
    /// stamps its revision in the worker job itself. Once queued, the permit is
    /// owned by the closure rather than the async waiter: cancelling that
    /// waiter cannot drop the guard before the mutation executes. Acquiring
    /// before enqueueing also means the worker never blocks on a read permit
    /// whose holder might need to queue a refresh read behind this mutation.
    pub(crate) async fn call_runtime_release<T, F>(&self, run: F) -> Result<T, StateError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Db) -> Result<T, StateError> + Send + 'static,
    {
        let permit = runtime_release().write().await;
        self.call(move |db| {
            let _permit = permit;
            note_runtime_release_mutation();
            run(db)
        })
        .await
    }
}

pub(crate) struct Worker {
    queue: Option<Queue>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    /// Spawns the worker and returns it together with the outcome of opening
    /// the databases.
    pub(crate) fn spawn(
        paths: crate::StatePaths,
    ) -> Result<(Self, oneshot::Receiver<Result<(), StateError>>), StateError> {
        let (tx, rx) = mpsc::channel(QUEUE_BOUND);
        let (init_tx, init_rx) = oneshot::channel();
        let handle = std::thread::Builder::new()
            .name("hfdrive-state-db".to_owned())
            .spawn(move || worker_main(paths, init_tx, rx))
            .map_err(StateError::Io)?;
        Ok((
            Self {
                queue: Some(Queue { tx }),
                handle: Some(handle),
            },
            init_rx,
        ))
    }

    pub(crate) fn queue(&self) -> Queue {
        self.queue
            .as_ref()
            .expect("the queue lives as long as the worker")
            .clone()
    }

    /// Queues a shutdown after the commands already queued have run. The
    /// worker checkpoints the WAL before it exits.
    pub(crate) async fn shutdown(&self) -> Result<(), StateError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let job = Job {
            run: Box::new(move |db: &mut Db| {
                let _ = reply_tx.send(db.checkpoint());
            }),
            shutdown: true,
        };
        self.queue()
            .tx
            .send(job)
            .await
            .map_err(|_| StateError::WorkerStopped)?;
        reply_rx.await.map_err(|_| StateError::WorkerStopped)??;
        Ok(())
    }

    /// Joins the worker thread. Blocks the calling task until the thread has
    /// exited, so callers run it on a blocking pool.
    pub(crate) async fn join(&mut self) -> Result<(), StateError> {
        // Drop our own sender first: the worker exits when its queue closes,
        // so holding the sender across a blocking join would deadlock.
        self.queue.take();
        if let Some(handle) = self.handle.take() {
            tokio::task::spawn_blocking(move || handle.join())
                .await
                .map_err(|_| StateError::WorkerStopped)?
                .map_err(|_| StateError::WorkerStopped)?;
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // Queue a best-effort shutdown so the worker drains, checkpoints, and
        // exits even if `close` was never called; then release our sender.
        // The thread is deliberately not joined here: live `AccountStore`
        // handles may still hold queue senders, and blocking in `Drop` on
        // them would deadlock. Every command commits durably before replying,
        // so a detached exit loses nothing.
        if let Some(queue) = self.queue.as_ref() {
            let job = Job {
                run: Box::new(|db: &mut Db| {
                    let _ = db.checkpoint();
                }),
                shutdown: true,
            };
            let _ = queue.tx.try_send(job);
        }
        // With no account/queue handles left, no other sender can keep the
        // worker alive. Joining here prevents an immediate reopen from racing
        // the detached SQLite connection and seeing `DatabaseBusy`.
        let join = self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.tx.strong_count() == 1);
        self.queue.take();
        if join {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

fn worker_main(
    paths: crate::StatePaths,
    init_tx: oneshot::Sender<Result<(), StateError>>,
    mut rx: mpsc::Receiver<Job>,
) {
    let mut db = match Db::open(paths) {
        Ok(db) => db,
        Err(error) => {
            let _ = init_tx.send(Err(error));
            return;
        }
    };
    if init_tx.send(Ok(())).is_err() {
        // The caller went away before the databases were opened.
        return;
    }
    while let Some(job) = rx.blocking_recv() {
        let shutdown = job.shutdown;
        (job.run)(&mut db);
        if shutdown {
            // Drain the commands that were already queued before stopping; a
            // command queued after this point fails with `WorkerStopped`.
            while let Ok(job) = rx.try_recv() {
                (job.run)(&mut db);
            }
            break;
        }
    }
    let _ = db.checkpoint();
}
