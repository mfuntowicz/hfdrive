//! In-memory `SessionShardInterface` for wasm32-unknown-unknown.
//!
//! Mirrors the native API in `super::native` but keeps all shard data in
//! memory — no disk staging, no resume support. Global-dedup shards
//! fetched from CAS are parsed in-process and held in a small bounded
//! FIFO `dedup_cache`, separate from the session shard so they are not
//! re-uploaded.

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::Mutex;
use web_time::{SystemTime, UNIX_EPOCH};
use xet_client::cas_client::Client;
use xet_core_structures::merklehash::MerkleHash;
use xet_core_structures::metadata_shard::MDBShardInfo;
use xet_core_structures::metadata_shard::file_structs::{FileDataSequenceEntry, MDBFileInfo};
use xet_core_structures::metadata_shard::shard_in_memory::MDBInMemoryShard;
use xet_core_structures::metadata_shard::xorb_structs::MDBXorbInfo;
use xet_runtime::core::XetContext;

use crate::error::Result;
use crate::processing::configurations::TranslatorConfig;

/// Maximum number of fetched global-dedup shards held in `dedup_cache`.
/// At ~3-4k chunk lookup entries per shard this bounds the cache at a
/// few MB of metadata, which is comfortable for browser sessions.
const DEDUP_CACHE_MAX_SHARDS: usize = 32;

/// A global-dedup shard fetched from CAS: the parsed lookup tables plus the
/// shard's header/footer metadata (per-shard HMAC key, key expiry).
struct CachedDedupShard {
    info: MDBShardInfo,
    shard: MDBInMemoryShard,
}

pub struct SessionShardInterface {
    ctx: XetContext,
    client: Arc<dyn Client + Send + Sync>,
    dry_run: bool,
    session_shard: Mutex<MDBInMemoryShard>,
    /// Bounded FIFO of shards fetched via global dedup queries; the oldest
    /// shard is evicted on overflow. Holds individual shards (not a single
    /// union) so eviction doesn't lose every fetched shard at once, and so
    /// each shard's HMAC key applies only to its own lookups.
    dedup_cache: Mutex<VecDeque<CachedDedupShard>>,
    // HF Drive patch (see `vendor/xet-core/README.md`): the shard uploads'
    // own task set — an independently abortable local owner the session's
    // drain can join. The wasm spawn accepts `?Send` futures, so the inline
    // upload runs here (not inside the caller's finalization future, which
    // may be retained while the drain runs) with no `Send` bound anywhere.
    shard_uploads: Arc<super::super::file_upload_session::XorbUploadSet>,
}

impl SessionShardInterface {
    pub async fn new(
        ctx: &XetContext,
        _config: Arc<TranslatorConfig>,
        client: Arc<dyn Client + Send + Sync>,
        dry_run: bool,
    ) -> Result<Self> {
        Ok(Self {
            ctx: ctx.clone(),
            client,
            dry_run,
            session_shard: Mutex::new(MDBInMemoryShard::default()),
            dedup_cache: Mutex::new(VecDeque::with_capacity(DEDUP_CACHE_MAX_SHARDS)),
            shard_uploads: super::super::file_upload_session::XorbUploadSet::new(),
        })
    }

    /// Fetch a global-dedup shard from CAS for the given chunk hash, parse
    /// it in memory, and push it into the bounded FIFO `dedup_cache`. CAS
    /// errors are logged and swallowed (matching native's behavior); the
    /// caller treats them as "no shard available."
    pub async fn query_dedup_shard_by_chunk(&self, chunk_hash: &MerkleHash) -> Result<bool> {
        let shard_bytes = match self
            .client
            .query_for_global_dedup_shard(&self.ctx.config.data.default_prefix, chunk_hash)
            .await
        {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(false),
            Err(e) => {
                tracing::warn!(error = ?e, "global dedup query failed");
                return Ok(false);
            },
        };

        let mut reader = Cursor::new(shard_bytes.as_ref());
        let info = MDBShardInfo::load_from_reader(&mut reader)?;
        reader.set_position(0);
        let shard = MDBInMemoryShard::from_reader(&mut reader)?;

        let mut guard = self.dedup_cache.lock().await;
        guard.push_back(CachedDedupShard { info, shard });
        while guard.len() > DEDUP_CACHE_MAX_SHARDS {
            guard.pop_front();
        }
        Ok(true)
    }

    /// Query the in-memory session shard first, then the global-dedup cache.
    /// The third tuple element ("already uploaded") is `false` for session
    /// hits and `true` for dedup-cache hits, since cache entries come from
    /// shards the server already has.
    pub async fn chunk_hash_dedup_query(
        &self,
        query_hashes: &[MerkleHash],
    ) -> Result<Option<(usize, FileDataSequenceEntry, bool)>> {
        {
            let guard = self.session_shard.lock().await;
            if let Some((n, fse)) = guard.chunk_hash_dedup_query(query_hashes) {
                return Ok(Some((n, fse, false)));
            }
        }

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let guard = self.dedup_cache.lock().await;
        for entry in guard.iter() {
            let expiry = entry.info.metadata.shard_key_expiry;
            if expiry != 0 && now > expiry {
                continue;
            }
            // Production CAS keys the chunk hashes in returned shards with a
            // per-shard HMAC key from the footer; the query hashes must be
            // keyed the same way for lookups to match.
            let hit = match entry.info.chunk_hmac_key() {
                Some(key) => {
                    let keyed: Vec<MerkleHash> = query_hashes.iter().map(|h| h.hmac(key)).collect();
                    entry.shard.chunk_hash_dedup_query(&keyed)
                },
                None => entry.shard.chunk_hash_dedup_query(query_hashes),
            };
            if let Some((n, fse)) = hit {
                return Ok(Some((n, fse, true)));
            }
        }
        Ok(None)
    }

    pub async fn add_xorb_block(&self, xorb_block_contents: Arc<MDBXorbInfo>) -> Result<()> {
        let mut guard = self.session_shard.lock().await;
        guard.add_xorb_block(xorb_block_contents)?;
        Ok(())
    }

    /// No-op on wasm: the native impl uses this to stage xorb metadata on disk
    /// for crash recovery, which we don't support.
    pub async fn add_uploaded_xorb_block(&self, _xorb_block_contents: Arc<MDBXorbInfo>) -> Result<()> {
        Ok(())
    }

    pub async fn add_file_reconstruction_info(&self, file_info: MDBFileInfo) -> Result<()> {
        let mut guard = self.session_shard.lock().await;
        guard.add_file_reconstruction_info(file_info)?;
        Ok(())
    }

    pub async fn session_file_info_list(&self) -> Result<Vec<MDBFileInfo>> {
        let guard = self.session_shard.lock().await;
        Ok(guard.file_content.values().cloned().collect())
    }

    /// HF Drive patch: the shard upload runs in the interface's own task set,
    /// so quiescence and the drain reach it regardless of what the caller's
    /// finalization future does with its own future.
    pub(crate) fn shard_work_inflight(&self) -> bool {
        self.shard_uploads.inflight()
    }

    pub(crate) async fn abort_and_drain_shard_work(&self) {
        self.shard_uploads.abort_and_drain().await;
    }

    pub(crate) fn abort_shard_work_now(&self) {
        self.shard_uploads.abort_now();
    }

    /// Serializes the in-memory shard and uploads it via the CAS client.
    /// Returns the byte count uploaded.
    pub async fn upload_and_register_session_shards(&self) -> Result<u64> {
        let (shard_data, n_bytes) = {
            let guard = self.session_shard.lock().await;
            if guard.is_empty() {
                return Ok(0);
            }
            let data = guard.to_bytes()?;
            let n = data.len() as u64;
            (data, n)
        };

        if self.dry_run {
            return Ok(n_bytes);
        }

        // HF Drive patch: the upload runs in the interface's own task set —
        // an independently abortable local owner the drain can join — never
        // inside the caller's future, which may be retained (and go unpollled)
        // while a drain waits for the upload to stop. Its body observes the
        // set's persistent cancellation like every other upload body.
        let client = self.client.clone();
        let shard_uploads = self.shard_uploads.clone();
        let shard_cause = self.shard_uploads.clone();
        let body_cancel = shard_uploads.cancellation();
        if !shard_uploads
            .spawn(async move {
                let mut cancelled = body_cancel;
                tokio::select! {
                    _ = crate::processing::file_upload_session::await_cancellation(&mut cancelled) => Err(shard_cause
                        .retained_cause()
                        .unwrap_or_else(|| crate::error::DataError::UploadTaskError(
                            "shard upload cancelled by the session teardown".to_owned(),
                        ))),
                    result = async move {
                        let permit = client.acquire_upload_permit().await?;
                        client.upload_shard(Bytes::from(shard_data), permit, None).await?;
                        Ok(())
                    } => result,
                }
            })
            .await
        {
            return Err(shard_uploads
                .retained_cause()
                .unwrap_or_else(|| crate::error::DataError::UploadTaskError(
                    "session cancelled before the shard upload was queued".to_owned(),
                )));
        }
        shard_uploads.join_all().await?;
        Ok(n_bytes)
    }
}
