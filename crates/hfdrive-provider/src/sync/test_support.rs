use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use bytes::Bytes;
use hfdrive_core::ids::{CommitId, OperationId};
use hfdrive_core::storage::{
    ByteRange, ObjectRef, OrdinaryPath, PayloadKey, Sha256Digest, StableSnapshot, XetFileId,
};
use hfdrive_hf::{CasCommitCheckpoint, EventCursor, IngestionCheckpoint, NativeError, RangeCache};
use hfdrive_publication::ancestry::AncestryCursor;
use hfdrive_publication::coordinator::{
    InitOutcome, PublicationCandidate, PublicationEvidence, PublishResult, UncertainResolution,
};
use hfdrive_publication::transport::ControlKey;
use hfdrive_publication::{
    MetadataRecord, OpaqueEtag, OrdinaryChunks, OrdinaryObservation, OrdinaryWrite,
    PublicationError, PublishOutcome,
};
use tokio_util::sync::CancellationToken;

use crate::remote_watch::{EventFeed, RemoteEvents};

use super::ordinary_remote::{
    self, OrdinaryCursor, OrdinaryEntry, OrdinaryGuard, OrdinaryListing, OrdinaryObject,
    OrdinaryWriteOutcome, SyncRecord,
};
use super::remote::{RangeSource, RemoteError, RemoteHead, RemoteOps};

/// A read-only boundary: unexpected effects fail the test, never pretend success.
#[derive(Default)]
pub(crate) struct HeadOnlyRemote {
    pub head: Option<RemoteHead>,
    pub head_reads: Arc<AtomicUsize>,
    pub metadata: Option<Bytes>,
    pub records: Vec<(MetadataRecord, Bytes)>,
    pub metadata_reads: std::sync::Mutex<Vec<MetadataRecord>>,
    pub initializations: std::sync::Mutex<std::collections::VecDeque<InitOutcome>>,
    pub initialization_candidates: std::sync::Mutex<Vec<PublicationCandidate>>,
}

impl HeadOnlyRemote {
    pub fn metadata_read_count(&self, record: MetadataRecord) -> usize {
        self.metadata_reads
            .lock()
            .unwrap()
            .iter()
            .filter(|read| **read == record)
            .count()
    }

    /// Canonical committed metadata for deterministic planning/cache tests.
    pub async fn catalog(
        workspace: hfdrive_core::ids::WorkspaceId,
        commit: CommitId,
        items: &[hfdrive_core::format::ItemRecord],
    ) -> (Self, hfdrive_core::catalog::CatalogRoot) {
        let (records, catalog_root, head) = committed_catalog(workspace, commit, items).await;
        (
            Self {
                head: Some(head),
                records,
                ..Default::default()
            },
            catalog_root,
        )
    }
}

/// Canonical committed metadata for deterministic round tests: the exact
/// records a reader may fetch and the head naming them. The head carries no
/// validator — only a real `GET` response ever produces one — so a writable
/// round must pair it with its own observed strong validator.
pub(crate) async fn committed_catalog(
    workspace: hfdrive_core::ids::WorkspaceId,
    commit: CommitId,
    items: &[hfdrive_core::format::ItemRecord],
) -> (
    Vec<(MetadataRecord, Bytes)>,
    hfdrive_core::catalog::CatalogRoot,
    RemoteHead,
) {
    use hfdrive_core::catalog::{CatalogWriter, InMemoryPageStore, PageSink};
    use hfdrive_core::format::{self, CommitV1, HeadV1};
    use hfdrive_core::ids::{DeviceId, GenerationId};
    let root_item = items.iter().find(|item| item.parent_id.is_none()).unwrap();
    let (root, initial) =
        hfdrive_core::catalog::initialize(root_item.item_id, root_item.item_revision).unwrap();
    let mut store = InMemoryPageStore::new();
    for (hash, page) in &initial.pages {
        store.store(*hash, page).await.unwrap();
    }
    let mut writer = CatalogWriter::new(&mut store, root);
    for item in items {
        writer.insert_item(item).await.unwrap();
    }
    let catalog = writer.commit().unwrap();
    let mut records = Vec::new();
    for (hash, page) in initial.pages.into_iter().chain(catalog.pages) {
        records.push((
            MetadataRecord::Catalog(hash),
            format::to_page_bytes(&page).unwrap().into(),
        ));
    }
    for item in items {
        if let Some(version) = item.content_version_id {
            records.push((
                MetadataRecord::Version(version),
                version_metadata(workspace, version),
            ));
        }
    }
    let commit_record = CommitV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        commit_id: commit,
        parent_commit_id: None,
        catalog_root: catalog.root.digest(),
        operation_ids: vec![root_item.item_revision],
        changes: Vec::new(),
        device_id: DeviceId::new(),
        created_at: "2026-11-17T00:00:00Z".to_owned(),
    };
    records.push((
        MetadataRecord::Commit(commit),
        format::to_commit_bytes(&commit_record).unwrap().into(),
    ));
    let head = RemoteHead {
        head: HeadV1 {
            format: format::FORMAT_NAME.to_owned(),
            schema_version: format::SCHEMA_VERSION,
            workspace_id: workspace,
            root_item_id: root_item.item_id,
            commit_id: commit,
            generation: GenerationId::new(),
            required_features: format::required_features(),
        },
        etag: None,
    };
    (records, catalog.root, head)
}

fn version_metadata_parts(
    workspace: hfdrive_core::ids::WorkspaceId,
    version: hfdrive_core::ids::VersionId,
    size: u64,
    sha256: Sha256Digest,
) -> Bytes {
    use hfdrive_core::format::{self, DisplayMetadata, VersionV1};
    use hfdrive_core::ids::UploadId;
    use hfdrive_core::storage::{PayloadKey, XetFileId};
    format::to_version_bytes(&VersionV1 {
        format: format::FORMAT_NAME.to_owned(),
        schema_version: format::SCHEMA_VERSION,
        workspace_id: workspace,
        version_id: version,
        object_key: PayloadKey::new(
            UploadId::from_uuid(*version.as_uuid()).expect("a UUID is never nil"),
        ),
        size,
        sha256,
        xet_file_id: Some(
            XetFileId::new(
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned(),
            )
            .unwrap(),
        ),
        display: DisplayMetadata {
            name: "file.bin".to_owned(),
            modified_at: "2026-11-17T00:00:00Z".to_owned(),
        },
    })
    .unwrap()
    .into()
}

pub(crate) fn version_metadata(
    workspace: hfdrive_core::ids::WorkspaceId,
    version: hfdrive_core::ids::VersionId,
) -> Bytes {
    version_metadata_parts(workspace, version, 4, Sha256Digest::of(version.as_bytes()))
}

/// Canonical version metadata for an exact peer-committed payload.
pub(crate) fn version_content_metadata(
    workspace: hfdrive_core::ids::WorkspaceId,
    version: hfdrive_core::ids::VersionId,
    bytes: &[u8],
) -> Bytes {
    version_metadata_parts(
        workspace,
        version,
        bytes.len() as u64,
        Sha256Digest::of(bytes),
    )
}

pub(crate) struct UnusedReader;

impl RangeSource for UnusedReader {
    async fn next_chunk(&mut self, _: &CancellationToken) -> Result<Option<Bytes>, RemoteError> {
        panic!("unexpected range read in a HEAD-only scenario")
    }

    fn cancel(&mut self) {
        panic!("unexpected range cancellation in a HEAD-only scenario")
    }
}

pub(crate) struct UnusedOrdinaryRead;

impl OrdinaryChunks for UnusedOrdinaryRead {
    fn observed(&self) -> &OrdinaryObservation {
        panic!("unexpected ordinary read in a HEAD-only scenario")
    }

    async fn next_chunk(
        &mut self,
        _: &CancellationToken,
    ) -> Result<Option<Bytes>, PublicationError> {
        panic!("unexpected ordinary read in a HEAD-only scenario")
    }
}

pub(crate) struct UnusedEvents;

impl RemoteEvents for UnusedEvents {
    fn open_events(
        &self,
        _: Option<EventCursor>,
        _: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn EventFeed>, NativeError>> + Send>> {
        Box::pin(async { panic!("unexpected event stream in a HEAD-only scenario") })
    }
}

impl RemoteOps for HeadOnlyRemote {
    type Reader = UnusedReader;
    type Events = UnusedEvents;
    type OrdinaryReader = UnusedOrdinaryRead;

    fn event_source(&self) -> Result<Self::Events, RemoteError> {
        Err(RemoteError::Transport)
    }

    async fn read_head(&self, _: &CancellationToken) -> Result<Option<RemoteHead>, RemoteError> {
        self.head_reads.fetch_add(1, Ordering::Relaxed);
        Ok(self.head.clone())
    }

    async fn initialize(
        &self,
        candidate: PublicationCandidate,
        _: &CancellationToken,
    ) -> Result<InitOutcome, RemoteError> {
        self.initialization_candidates
            .lock()
            .unwrap()
            .push(candidate);
        Ok(self
            .initializations
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected initialization in a HEAD-only scenario"))
    }

    async fn publish(
        &self,
        _: &RemoteHead,
        _: PublicationCandidate,
        _: &CancellationToken,
    ) -> Result<PublishResult, RemoteError> {
        panic!("unexpected publication in a HEAD-only scenario")
    }

    async fn resolve_uncertain(
        &self,
        _: &PublicationCandidate,
        _: Option<AncestryCursor>,
        _: &CancellationToken,
    ) -> Result<UncertainResolution, RemoteError> {
        panic!("unexpected ancestry resolution in a HEAD-only scenario")
    }

    async fn find_committed_operation(
        &self,
        _: CommitId,
        _: OperationId,
        _: &CancellationToken,
    ) -> Result<Option<CommitId>, RemoteError> {
        panic!("unexpected operation search in a HEAD-only scenario")
    }

    async fn read_metadata(
        &self,
        record: MetadataRecord,
        _: &CancellationToken,
    ) -> Result<Bytes, RemoteError> {
        self.metadata_reads.lock().unwrap().push(record);
        self.records
            .iter()
            .find(|(key, _)| *key == record)
            .map(|(_, body)| body.clone())
            .or_else(|| self.metadata.clone())
            .ok_or(RemoteError::RemoteContentUnavailable)
    }

    async fn ingest_payload(
        &self,
        _: &StableSnapshot,
        _: &CancellationToken,
    ) -> Result<IngestionCheckpoint, RemoteError> {
        panic!("unexpected ingestion in a HEAD-only scenario")
    }

    async fn commit_payload_cas(
        &self,
        _: &StableSnapshot,
        _: &IngestionCheckpoint,
        _: &CancellationToken,
    ) -> Result<CasCommitCheckpoint, RemoteError> {
        panic!("unexpected CAS commit in a HEAD-only scenario")
    }

    async fn bind_payload(
        &self,
        _: &StableSnapshot,
        _: &CasCommitCheckpoint,
        _: &CancellationToken,
    ) -> Result<ObjectRef, RemoteError> {
        panic!("unexpected payload binding in a HEAD-only scenario")
    }

    async fn open_range(
        &self,
        _: &ObjectRef,
        _: ByteRange,
        _: &RangeCache,
        _: &CancellationToken,
    ) -> Result<Self::Reader, RemoteError> {
        panic!("unexpected range open in a HEAD-only scenario")
    }

    async fn probe_read(&self, _: &CancellationToken) -> Result<(), RemoteError> {
        panic!("unexpected read probe in a HEAD-only scenario")
    }

    async fn probe_write(&self, _: &CancellationToken) -> Result<(), RemoteError> {
        panic!("unexpected write probe in a HEAD-only scenario")
    }

    // The whole ordinary surface is refused, never faked: this boundary
    // cannot serve ordinary work at all, and the ordinary pass parks such
    // drift as pending instead of failing unrelated catalog work. No
    // inventory, no observation and no write outcome is ever pretended.

    async fn list_ordinary(
        &self,
        _: Option<OrdinaryCursor>,
        _: &CancellationToken,
    ) -> Result<OrdinaryListing, RemoteError> {
        Err(RemoteError::ReadOnly)
    }

    async fn observe_ordinary(
        &self,
        _: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Option<OrdinaryObject>, RemoteError> {
        Err(RemoteError::ReadOnly)
    }

    async fn open_ordinary(
        &self,
        _: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Self::OrdinaryReader, RemoteError> {
        Err(RemoteError::ReadOnly)
    }

    async fn write_ordinary(
        &self,
        _: &OrdinaryPath,
        _: OrdinaryGuard,
        _: &StableSnapshot,
        _: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        Err(RemoteError::ReadOnly)
    }

    async fn read_sync_record(
        &self,
        _: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Option<SyncRecord>, RemoteError> {
        Err(RemoteError::ReadOnly)
    }

    async fn write_sync_record(
        &self,
        _: &OrdinaryPath,
        _: OrdinaryGuard,
        _: Bytes,
        _: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        Err(RemoteError::ReadOnly)
    }
}

pub(crate) struct TestConnection {
    pub directory: tempfile::TempDir,
    pub root: std::path::PathBuf,
    pub state: hfdrive_state::StateStore,
    pub account: hfdrive_state::AccountStore,
    pub connection: hfdrive_core::ids::ConnectionId,
    pub workspace: hfdrive_core::ids::WorkspaceId,
    pub root_item: hfdrive_core::ids::ItemId,
    pub plan_cache: super::plan::PlanCache,
}

pub(crate) async fn connection_fixture() -> TestConnection {
    use hfdrive_core::ids::{AccountKey, ItemId, WorkspaceId};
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
    let workspace = WorkspaceId::new();
    let root_item = ItemId::new();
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
        plan_cache: super::plan::PlanCache::default(),
    }
}

// ---------------------------------------------------------------------------
// Deterministic in-memory ordinary backend
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MemoryState {
    objects: BTreeMap<String, MemoryObject>,
    directories: BTreeSet<String>,
    records: BTreeMap<String, MemoryRecord>,
    /// Objects the listing service fails to return: present for direct
    /// observation, absent from every listing page.
    hidden: BTreeSet<String>,
    /// The next write effect lands but its answer is lost on the way back.
    lose_next_response: bool,
    /// Dispatched write effects (guarded attempts included).
    writes: usize,
    revision: u64,
}

struct MemoryObject {
    bytes: Bytes,
    etag: String,
    /// The listing stamp of this object; `None` when the listing has none.
    modified: Option<String>,
    /// Native content identity reported by the listing, when the scenario
    /// models a service that exposes it.
    content_id: Option<String>,
}

struct MemoryRecord {
    bytes: Bytes,
    etag: String,
}

impl MemoryState {
    /// Deterministic strong validators: `"mem-<revision>"`.
    fn mint(&mut self) -> String {
        self.revision += 1;
        format!("\"mem-{}\"", self.revision)
    }
}

fn minted(etag: String) -> OpaqueEtag {
    OpaqueEtag::new(etag).expect("minted validators are strong")
}

/// The evidence of one dispatched candidate, derived exactly as the
/// coordinator derives it: the candidate's own commit id and generation, the
/// operations it names and the exact candidate `HEAD` bytes.
fn publication_evidence(candidate: &PublicationCandidate) -> PublicationEvidence {
    PublicationEvidence {
        candidate_commit: candidate.commit.commit_id,
        head_generation: candidate.head.generation,
        operation_ids: candidate.commit.operation_ids.clone(),
        head_bytes_sha256: Sha256Digest::of(
            &hfdrive_publication::coordinator::to_head_bytes(&candidate.head)
                .expect("the candidate HEAD is canonical"),
        ),
        records: Vec::new(),
        uploads: Vec::new(),
        payloads: Vec::new(),
    }
}

/// The flushed capture one guarded write streams from. A capture whose file
/// drifted from its stable record fails before any effect, exactly like the
/// production transport's source-checksum gate.
fn captured(source: &StableSnapshot) -> Result<Bytes, RemoteError> {
    let bytes = std::fs::read(&source.path).map_err(|_| RemoteError::SourceChanged)?;
    if bytes.len() as u64 != source.size || Sha256Digest::of(&bytes) != source.sha256 {
        return Err(RemoteError::SourceChanged);
    }
    Ok(Bytes::from(bytes))
}

/// One bounded ordinary read: the destination evidence of the exact content
/// version read, delivered in chunk-sized zero-copy pieces.
pub(crate) struct MemoryOrdinaryRead {
    observed: OrdinaryObservation,
    chunks: std::vec::IntoIter<Bytes>,
}

impl OrdinaryChunks for MemoryOrdinaryRead {
    fn observed(&self) -> &OrdinaryObservation {
        &self.observed
    }

    async fn next_chunk(
        &mut self,
        _: &CancellationToken,
    ) -> Result<Option<Bytes>, PublicationError> {
        Ok(self.chunks.next())
    }
}

/// Bounded reads of retained managed bytes, used when a later batch publishes
/// a conflict copy whose only write source is its retained payload.
pub(crate) struct MemoryRangeRead {
    body: Vec<u8>,
    at: usize,
    end: usize,
    chunk: usize,
}

impl RangeSource for MemoryRangeRead {
    async fn next_chunk(&mut self, _: &CancellationToken) -> Result<Option<Bytes>, RemoteError> {
        if self.at == self.end {
            return Ok(None);
        }
        let end = self.at.saturating_add(self.chunk).min(self.end);
        let piece = Bytes::copy_from_slice(&self.body[self.at..end]);
        self.at = end;
        Ok(Some(piece))
    }

    fn cancel(&mut self) {}
}

struct ScriptedPublication {
    answer: PublishOutcome,
    /// An ambiguous answer may have landed its exact candidate before the
    /// response was lost. Committed answers always land.
    land_ambiguous: bool,
}

/// Deterministic in-memory remote behind the full [`RemoteOps`] surface: the
/// ordinary bucket plus, opt-in, the committed catalog side a complete round
/// needs (head, metadata records, retained payloads and scripted conditional
/// publications). Every ordinary write is guarded by construction (there is
/// no unguarded method to call), absence is only ever a direct observation,
/// listings page deterministically and can be made incomplete, and a lost
/// response is reported as `Ambiguous` with no fabricated evidence — never as
/// success. Unconfigured, the catalog side refuses every call exactly as the
/// ordinary-only shape does.
pub(crate) struct MemoryRemote {
    state: std::sync::Mutex<MemoryState>,
    read_only: bool,
    page_size: usize,
    chunk_size: usize,
    /// The committed head and the exact metadata records a reader may fetch.
    head: std::sync::Mutex<Option<RemoteHead>>,
    metadata: std::sync::Mutex<Vec<(MetadataRecord, Bytes)>>,
    /// Retained payload bytes by immutable object key.
    payloads: std::sync::Mutex<BTreeMap<String, Vec<u8>>>,
    /// One scripted answer per authorized conditional publication.
    answers: std::sync::Mutex<std::collections::VecDeque<ScriptedPublication>>,
    /// The evidence derived from every dispatched candidate, in order.
    published: std::sync::Mutex<Vec<hfdrive_publication::coordinator::PublicationEvidence>>,
    /// The exact candidates dispatched by the provider, in order.
    candidates: std::sync::Mutex<Vec<PublicationCandidate>>,
    /// Fail one ordinary write before its guarded effect, as a transient
    /// transport error rather than a precondition or ambiguous outcome.
    fail_next_ordinary_write: std::sync::Mutex<bool>,
}

impl MemoryRemote {
    pub(crate) fn new(page_size: usize, chunk_size: usize) -> Self {
        Self {
            state: std::sync::Mutex::new(MemoryState::default()),
            read_only: false,
            page_size,
            chunk_size,
            head: std::sync::Mutex::new(None),
            metadata: std::sync::Mutex::new(Vec::new()),
            payloads: std::sync::Mutex::new(BTreeMap::new()),
            answers: std::sync::Mutex::new(std::collections::VecDeque::new()),
            published: std::sync::Mutex::new(Vec::new()),
            candidates: std::sync::Mutex::new(Vec::new()),
            fail_next_ordinary_write: std::sync::Mutex::new(false),
        }
    }

    /// The read-only shape: native listing and record reads work (the record
    /// read carries no validator), everything else is refused explicitly and
    /// zero writes are ever dispatched.
    pub(crate) fn read_only(page_size: usize, chunk_size: usize) -> Self {
        Self {
            read_only: true,
            ..Self::new(page_size, chunk_size)
        }
    }

    /// Serves the committed catalog side of a complete round.
    pub(crate) fn serve_catalog(&self, head: RemoteHead, metadata: Vec<(MetadataRecord, Bytes)>) {
        *self.head.lock().unwrap() = Some(head);
        *self.metadata.lock().unwrap() = metadata;
    }

    /// Serves retained bytes for a peer's immutable version object.
    pub(crate) fn seed_payload(&self, key: PayloadKey, bytes: &[u8]) {
        self.payloads
            .lock()
            .unwrap()
            .insert(key.to_string(), bytes.to_vec());
    }

    /// Authorizes exactly one conditional publication, answered with the
    /// evidence of the dispatched candidate.
    pub(crate) fn script_publication(&self, answer: PublishOutcome) {
        self.answers.lock().unwrap().push_back(ScriptedPublication {
            answer,
            land_ambiguous: false,
        });
    }

    /// Authorizes one HEAD effect that lands but returns `Ambiguous`, exactly
    /// the empty-outbox lost-response case that must be settled on restart.
    pub(crate) fn script_landed_ambiguous_publication(&self) {
        self.answers.lock().unwrap().push_back(ScriptedPublication {
            answer: PublishOutcome::Ambiguous,
            land_ambiguous: true,
        });
    }

    /// The evidence derived from every dispatched candidate, in order.
    pub(crate) fn published_evidence(
        &self,
    ) -> Vec<hfdrive_publication::coordinator::PublicationEvidence> {
        self.published.lock().unwrap().clone()
    }

    /// The exact candidate records dispatched by the provider, in order.
    pub(crate) fn published_candidates(&self) -> Vec<PublicationCandidate> {
        self.candidates.lock().unwrap().clone()
    }

    /// Seeds content already in the bucket (a Hub-side upload, not our write).
    pub(crate) fn seed(&self, key: &str, bytes: &[u8], modified: Option<&str>) {
        self.seed_with_content_id(key, bytes, modified, None);
    }

    /// Seeds an ordinary object with the native content identity a Xet-backed
    /// service would report.
    pub(crate) fn seed_with_content_id(
        &self,
        key: &str,
        bytes: &[u8],
        modified: Option<&str>,
        content_id: Option<String>,
    ) {
        let mut state = self.state.lock().unwrap();
        state.revision += 1;
        let etag = format!("\"mem-{}\"", state.revision);
        state.objects.insert(
            key.to_owned(),
            MemoryObject {
                bytes: Bytes::copy_from_slice(bytes),
                etag,
                modified: modified.map(str::to_owned),
                content_id,
            },
        );
    }

    /// Seeds one directory listing entry (exact spelling, e.g. `"Empty/"`).
    pub(crate) fn seed_directory(&self, key: &str) {
        self.state
            .lock()
            .unwrap()
            .directories
            .insert(key.to_owned());
    }

    /// Seeds a pre-existing sync agreement record at its exact entry key.
    pub(crate) fn seed_record(&self, path: &OrdinaryPath, bytes: &[u8]) {
        let mut state = self.state.lock().unwrap();
        let etag = state.mint();
        state.records.insert(
            ControlKey::path_entry(path).as_str().to_owned(),
            MemoryRecord {
                bytes: Bytes::copy_from_slice(bytes),
                etag,
            },
        );
    }

    /// Marks an already seeded ordinary object as the exact settled content
    /// of a peer-committed catalog version. This keeps collection on the
    /// committed path instead of rediscovering the object as a new import.
    pub(crate) fn seed_present_agreement(
        &self,
        path: &OrdinaryPath,
        binding: hfdrive_core::path_agreement::AgreementBinding,
        item_id: hfdrive_core::ids::ItemId,
        version_id: hfdrive_core::ids::VersionId,
        revision: OperationId,
    ) {
        self.seed_present_agreement_at_revision(path, binding, item_id, version_id, revision, 1);
    }

    pub(crate) fn seed_present_agreement_at_revision(
        &self,
        path: &OrdinaryPath,
        binding: hfdrive_core::path_agreement::AgreementBinding,
        item_id: hfdrive_core::ids::ItemId,
        version_id: hfdrive_core::ids::VersionId,
        revision: OperationId,
        agreement_revision: u64,
    ) {
        use hfdrive_core::path_agreement::{AgreedContent, AgreedState, PathAgreement};
        let (size, sha256, validator) = {
            let state = self.state.lock().unwrap();
            let object = state
                .objects
                .get(path.as_str())
                .expect("the agreed object is seeded");
            (
                object.bytes.len() as u64,
                Sha256Digest::of(object.bytes.as_ref()),
                object.etag.clone(),
            )
        };
        let record = PathAgreement {
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            revision: agreement_revision,
            binding,
            path: path.clone(),
            agreed: AgreedState::Present(AgreedContent {
                size,
                sha256,
                validator,
                item_id,
                version_id,
                revision,
            }),
            pending: None,
        };
        let bytes = hfdrive_core::path_agreement::to_bytes(&record).unwrap();
        self.seed_record(path, &bytes);
    }

    /// A direct Hub-side deletion through another client: only a direct
    /// observation of the exact key reports it.
    pub(crate) fn direct_delete(&self, key: &str) {
        self.state.lock().unwrap().objects.remove(key);
    }

    /// Makes every listing page omit this key while direct observation still
    /// finds it: the incomplete-listing trap.
    pub(crate) fn hide(&self, key: &str) {
        self.state.lock().unwrap().hidden.insert(key.to_owned());
    }

    /// Arms one lost response: the next write effect lands but its answer is
    /// lost, so its outcome is unknown until settled against actual bytes.
    pub(crate) fn lose_next_response(&self) {
        self.state.lock().unwrap().lose_next_response = true;
    }

    /// Fails the next ordinary write before any object mutation. Control
    /// records and later ordinary writes are unaffected.
    pub(crate) fn fail_next_ordinary_write(&self) {
        *self.fail_next_ordinary_write.lock().unwrap() = true;
    }

    pub(crate) fn write_count(&self) -> usize {
        self.state.lock().unwrap().writes
    }

    pub(crate) fn bytes_of(&self, key: &str) -> Option<Bytes> {
        self.state
            .lock()
            .unwrap()
            .objects
            .get(key)
            .map(|object| object.bytes.clone())
    }

    fn list_page(&self, cursor: Option<OrdinaryCursor>) -> Result<OrdinaryListing, RemoteError> {
        let state = self.state.lock().unwrap();
        let offset = match cursor {
            None => 0,
            Some(cursor) => cursor
                .as_str()
                .strip_prefix("page:")
                .and_then(|rest| rest.parse::<usize>().ok())
                .ok_or_else(|| RemoteError::Rejected {
                    detail: "unknown inventory cursor".to_owned(),
                })?,
        };
        let mut visible: Vec<OrdinaryEntry> = Vec::new();
        for (key, object) in &state.objects {
            if state.hidden.contains(key) {
                continue;
            }
            visible.push(OrdinaryEntry {
                key: key.clone(),
                size: object.bytes.len() as u64,
                is_file: true,
                modified: object.modified.clone(),
                content_id: object.content_id.clone(),
            });
        }
        for key in &state.directories {
            if state.hidden.contains(key) {
                continue;
            }
            visible.push(OrdinaryEntry {
                key: key.clone(),
                size: 0,
                is_file: false,
                modified: None,
                content_id: None,
            });
        }
        visible.sort_by(|left, right| left.key.cmp(&right.key));
        let total = visible.len();
        let entries: Vec<OrdinaryEntry> = visible
            .into_iter()
            .skip(offset)
            .take(self.page_size)
            .collect();
        let walked = offset.saturating_add(entries.len());
        let next = (walked < total).then(|| OrdinaryCursor::new(format!("page:{walked}")));
        Ok(OrdinaryListing { entries, next })
    }

    fn add_metadata(
        metadata: &mut Vec<(MetadataRecord, Bytes)>,
        record: MetadataRecord,
        bytes: Vec<u8>,
    ) {
        if let Some((_, existing)) = metadata.iter().find(|(key, _)| *key == record) {
            assert_eq!(
                existing.as_ref(),
                bytes.as_slice(),
                "immutable records never change"
            );
        } else {
            metadata.push((record, Bytes::from(bytes)));
        }
    }

    /// Lands the candidate's immutable records and exact HEAD, just as the
    /// publication coordinator does before returning its committed evidence.
    pub(crate) fn land_candidate(&self, candidate: &PublicationCandidate) {
        let mut metadata = self.metadata.lock().unwrap();
        for version in &candidate.versions {
            Self::add_metadata(
                &mut metadata,
                MetadataRecord::Version(version.version_id),
                hfdrive_core::format::to_version_bytes(version).unwrap(),
            );
        }
        for (digest, page) in &candidate.catalog.pages {
            Self::add_metadata(
                &mut metadata,
                MetadataRecord::Catalog(*digest),
                hfdrive_core::format::to_page_bytes(page).unwrap(),
            );
        }
        Self::add_metadata(
            &mut metadata,
            MetadataRecord::Commit(candidate.commit.commit_id),
            hfdrive_core::format::to_commit_bytes(&candidate.commit).unwrap(),
        );
        drop(metadata);
        let etag = {
            let mut state = self.state.lock().unwrap();
            state.mint()
        };
        *self.head.lock().unwrap() = Some(RemoteHead {
            head: candidate.head.clone(),
            etag: Some(minted(etag)),
        });
    }

    fn land_object(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        source: &StableSnapshot,
    ) -> Result<OrdinaryWrite, RemoteError> {
        let bytes = captured(source)?;
        let mut state = self.state.lock().unwrap();
        state.writes += 1;
        let key = path.as_str();
        let current = state.objects.get(key);
        match &guard {
            OrdinaryGuard::Create if current.is_some() => {
                return Ok(OrdinaryWrite::from_answer(
                    PublishOutcome::PreconditionFailed,
                    None,
                ));
            }
            OrdinaryGuard::Replace(expected)
                if !current.is_some_and(|object| object.etag == expected.as_str()) =>
            {
                return Ok(OrdinaryWrite::from_answer(
                    PublishOutcome::PreconditionFailed,
                    None,
                ));
            }
            _ => {}
        }
        let etag = state.mint();
        let size = bytes.len() as u64;
        let modified = Some(format!("2026-12-03T00:00:{:02}Z", state.revision));
        state.objects.insert(
            key.to_owned(),
            MemoryObject {
                bytes,
                etag: etag.clone(),
                modified,
                content_id: None,
            },
        );
        if std::mem::take(&mut state.lose_next_response) {
            // The effect landed but its answer was lost: the outcome is
            // unknown and carries no evidence.
            return Ok(OrdinaryWrite::from_answer(PublishOutcome::Ambiguous, None));
        }
        let evidence = OrdinaryObservation::from_parts(path.clone(), size, minted(etag));
        Ok(OrdinaryWrite::from_answer(
            PublishOutcome::Committed,
            Some(evidence),
        ))
    }

    /// The bare control answer, exactly as the production transport returns
    /// it: success without any destination evidence.
    fn land_record(&self, key: &str, guard: OrdinaryGuard, bytes: Bytes) -> PublishOutcome {
        let mut state = self.state.lock().unwrap();
        state.writes += 1;
        let current = state.records.get(key);
        match &guard {
            OrdinaryGuard::Create if current.is_some() => {
                return PublishOutcome::PreconditionFailed;
            }
            OrdinaryGuard::Replace(expected)
                if !current.is_some_and(|record| record.etag == expected.as_str()) =>
            {
                return PublishOutcome::PreconditionFailed;
            }
            _ => {}
        }
        let etag = state.mint();
        state
            .records
            .insert(key.to_owned(), MemoryRecord { bytes, etag });
        if std::mem::take(&mut state.lose_next_response) {
            return PublishOutcome::Ambiguous;
        }
        PublishOutcome::Committed
    }
}

impl RemoteOps for MemoryRemote {
    type Reader = MemoryRangeRead;
    type Events = UnusedEvents;
    type OrdinaryReader = MemoryOrdinaryRead;

    fn event_source(&self) -> Result<Self::Events, RemoteError> {
        Err(RemoteError::Transport)
    }

    async fn read_head(&self, _: &CancellationToken) -> Result<Option<RemoteHead>, RemoteError> {
        match self.head.lock().unwrap().clone() {
            Some(head) => Ok(Some(head)),
            None => panic!("unexpected catalog read in an ordinary-memory scenario"),
        }
    }

    async fn initialize(
        &self,
        _: PublicationCandidate,
        _: &CancellationToken,
    ) -> Result<InitOutcome, RemoteError> {
        panic!("unexpected initialization in an ordinary-memory scenario")
    }

    async fn publish(
        &self,
        _: &RemoteHead,
        candidate: PublicationCandidate,
        _: &CancellationToken,
    ) -> Result<PublishResult, RemoteError> {
        let scripted = self.answers.lock().unwrap().pop_front().unwrap_or_else(|| {
            panic!(
                "unexpected publication in an ordinary-memory scenario: {:?} names {:?}",
                candidate
                    .commit
                    .changes
                    .iter()
                    .map(|change| (change.item_id, change.change, change.new_revision))
                    .collect::<Vec<_>>(),
                candidate
                    .versions
                    .iter()
                    .map(|version| version.display.name.clone())
                    .collect::<Vec<_>>()
            )
        });
        let evidence = publication_evidence(&candidate);
        self.published.lock().unwrap().push(evidence.clone());
        self.candidates.lock().unwrap().push(candidate.clone());
        if matches!(scripted.answer, PublishOutcome::Committed)
            || (matches!(scripted.answer, PublishOutcome::Ambiguous) && scripted.land_ambiguous)
        {
            self.land_candidate(&candidate);
        }
        Ok(match scripted.answer {
            PublishOutcome::Committed => PublishResult::Committed(evidence),
            PublishOutcome::PreconditionFailed => {
                PublishResult::PreconditionFailed { current: None }
            }
            PublishOutcome::Ambiguous => PublishResult::Ambiguous(evidence),
        })
    }

    async fn resolve_uncertain(
        &self,
        _: &PublicationCandidate,
        _: Option<AncestryCursor>,
        _: &CancellationToken,
    ) -> Result<UncertainResolution, RemoteError> {
        panic!("unexpected ancestry resolution in an ordinary-memory scenario")
    }

    async fn find_committed_operation(
        &self,
        from: CommitId,
        operation: OperationId,
        _: &CancellationToken,
    ) -> Result<Option<CommitId>, RemoteError> {
        let metadata = self.metadata.lock().unwrap();
        let mut cursor = Some(from);
        for _ in 0..128 {
            let Some(commit_id) = cursor else {
                return Ok(None);
            };
            let Some((_, body)) = metadata
                .iter()
                .find(|(record, _)| *record == MetadataRecord::Commit(commit_id))
            else {
                return Err(RemoteError::RemoteContentUnavailable);
            };
            let commit = hfdrive_core::format::from_commit_bytes(body)
                .map_err(|_| RemoteError::InvalidResponse)?;
            if commit.commit_id != commit_id {
                return Err(RemoteError::InvalidResponse);
            }
            if commit.operation_ids.contains(&operation) {
                return Ok(Some(commit_id));
            }
            cursor = commit.parent_commit_id;
        }
        Err(RemoteError::SearchIncomplete)
    }

    async fn read_metadata(
        &self,
        record: MetadataRecord,
        _: &CancellationToken,
    ) -> Result<Bytes, RemoteError> {
        let metadata = self.metadata.lock().unwrap();
        if metadata.is_empty() {
            panic!("unexpected metadata read in an ordinary-memory scenario");
        }
        metadata
            .iter()
            .find(|(key, _)| *key == record)
            .map(|(_, body)| body.clone())
            .ok_or(RemoteError::RemoteContentUnavailable)
    }

    async fn ingest_payload(
        &self,
        snapshot: &StableSnapshot,
        _: &CancellationToken,
    ) -> Result<IngestionCheckpoint, RemoteError> {
        if self.head.lock().unwrap().is_none() {
            panic!("unexpected ingestion in an ordinary-memory scenario");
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
        snapshot: &StableSnapshot,
        ingested: &IngestionCheckpoint,
        _: &CancellationToken,
    ) -> Result<CasCommitCheckpoint, RemoteError> {
        if self.head.lock().unwrap().is_none() {
            panic!("unexpected CAS commit in an ordinary-memory scenario");
        }
        let _ = snapshot;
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
        if self.head.lock().unwrap().is_none() {
            panic!("unexpected payload binding in an ordinary-memory scenario");
        }
        let bytes = std::fs::read(&snapshot.path).map_err(|_| RemoteError::SourceChanged)?;
        self.payloads
            .lock()
            .unwrap()
            .insert(format!("objects/{}", snapshot.upload_id), bytes);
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
            .payloads
            .lock()
            .unwrap()
            .get(&object.key.to_string())
            .cloned()
            .ok_or(RemoteError::RemoteContentUnavailable)?;
        let at = usize::try_from(range.start()).map_err(|_| RemoteError::InvalidResponse)?;
        let end =
            usize::try_from(range.end_exclusive()).map_err(|_| RemoteError::InvalidResponse)?;
        if at > end || end > body.len() {
            return Err(RemoteError::InvalidResponse);
        }
        Ok(MemoryRangeRead {
            body,
            at,
            end,
            chunk: self.chunk_size,
        })
    }

    async fn probe_read(&self, _: &CancellationToken) -> Result<(), RemoteError> {
        panic!("unexpected read probe in an ordinary-memory scenario")
    }

    async fn probe_write(&self, _: &CancellationToken) -> Result<(), RemoteError> {
        panic!("unexpected write probe in an ordinary-memory scenario")
    }

    async fn list_ordinary(
        &self,
        cursor: Option<OrdinaryCursor>,
        _: &CancellationToken,
    ) -> Result<OrdinaryListing, RemoteError> {
        self.list_page(cursor)
    }

    async fn observe_ordinary(
        &self,
        path: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Option<OrdinaryObject>, RemoteError> {
        if self.read_only {
            return Err(RemoteError::ReadOnly);
        }
        let state = self.state.lock().unwrap();
        Ok(state
            .objects
            .get(path.as_str())
            .map(|object| OrdinaryObject {
                size: object.bytes.len() as u64,
                validator: object.etag.clone(),
            }))
    }

    async fn open_ordinary(
        &self,
        path: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Self::OrdinaryReader, RemoteError> {
        if self.read_only {
            return Err(RemoteError::ReadOnly);
        }
        let state = self.state.lock().unwrap();
        let Some(object) = state.objects.get(path.as_str()) else {
            // An ordinary `GET` 404 is the path-scoped disappearance of this
            // exact key at this instant — never a deletion proof and never an
            // invalid response, mirroring the transport's verdict.
            return Err(RemoteError::RemoteContentUnavailable);
        };
        let observed = OrdinaryObservation::from_parts(
            path.clone(),
            object.bytes.len() as u64,
            minted(object.etag.clone()),
        );
        let mut rest = object.bytes.clone();
        let mut chunks = Vec::new();
        while !rest.is_empty() {
            let piece = rest.split_to(rest.len().min(self.chunk_size));
            chunks.push(piece);
        }
        Ok(MemoryOrdinaryRead {
            observed,
            chunks: chunks.into_iter(),
        })
    }

    async fn write_ordinary(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        source: &StableSnapshot,
        _: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        if self.read_only {
            return Err(RemoteError::ReadOnly);
        }
        if std::mem::take(&mut *self.fail_next_ordinary_write.lock().unwrap()) {
            return Err(RemoteError::Transport);
        }
        Ok(ordinary_remote::write_outcome(
            self.land_object(path, guard, source)?,
        ))
    }

    async fn read_sync_record(
        &self,
        path: &OrdinaryPath,
        _: &CancellationToken,
    ) -> Result<Option<SyncRecord>, RemoteError> {
        if !ordinary_remote::check_entry_grammar(path) {
            return Err(RemoteError::InvalidResponse);
        }
        let key = ControlKey::path_entry(path).as_str().to_owned();
        let state = self.state.lock().unwrap();
        Ok(state.records.get(&key).map(|record| SyncRecord {
            bytes: record.bytes.clone(),
            // The read-only native fallback carries no validator and none is
            // fabricated: only a supplemental read yields one.
            validator: (!self.read_only).then(|| minted(record.etag.clone())),
        }))
    }

    async fn write_sync_record(
        &self,
        path: &OrdinaryPath,
        guard: OrdinaryGuard,
        bytes: Bytes,
        _: &CancellationToken,
    ) -> Result<OrdinaryWriteOutcome, RemoteError> {
        if self.read_only {
            return Err(RemoteError::ReadOnly);
        }
        if !ordinary_remote::check_entry_grammar(path) {
            return Err(RemoteError::InvalidResponse);
        }
        let key = ControlKey::path_entry(path).as_str().to_owned();
        Ok(ordinary_remote::control_outcome(
            self.land_record(&key, guard, bytes),
        ))
    }
}

#[cfg(test)]
mod tests {
    use hfdrive_core::ids::{SnapshotId, UploadId};

    use super::*;

    fn path(key: &str) -> OrdinaryPath {
        OrdinaryPath::new(key.to_owned()).unwrap()
    }

    fn snapshot(directory: &std::path::Path, name: &str, bytes: &[u8]) -> StableSnapshot {
        let file = directory.join(name);
        std::fs::write(&file, bytes).unwrap();
        StableSnapshot {
            snapshot_id: SnapshotId::new(),
            upload_id: UploadId::new(),
            path: file,
            size: bytes.len() as u64,
            sha256: Sha256Digest::of(bytes),
        }
    }

    #[tokio::test]
    async fn paginated_inventory_preserves_exact_keys_shapes_sizes_and_stamps() {
        let cancel = CancellationToken::new();
        let remote = MemoryRemote::new(2, 4);
        remote.seed("photos/cat.jpg", b"meow", Some("2026-12-03T08:00:00Z"));
        remote.seed("photos/A.JPG", b"jpg!", Some("2026-12-03T08:00:01Z"));
        remote.seed("zero.txt", b"", None);
        remote.seed(
            "plain name 100% #é.txt",
            b"unicode",
            Some("2026-12-03T08:00:02Z"),
        );
        remote.seed(".hfdrive/HEAD", b"head", None);
        remote.seed_directory("Empty/");

        let mut walk = Vec::new();
        let mut cursor = None;
        let mut pages = 0;
        loop {
            let page = remote.list_ordinary(cursor, &cancel).await.unwrap();
            pages += 1;
            assert!(
                page.entries.len() <= 2,
                "every page stays inside the page bound"
            );
            walk.extend(page.entries);
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(pages, 3);
        let keys: Vec<&str> = walk.iter().map(|entry| entry.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                ".hfdrive/HEAD",
                "Empty/",
                "photos/A.JPG",
                "photos/cat.jpg",
                "plain name 100% #é.txt",
                "zero.txt",
            ],
            "the complete walk preserves every exact key, nothing normalized"
        );
        let cat = &walk[3];
        assert_eq!(cat.size, 4);
        assert!(cat.is_file);
        assert_eq!(cat.modified.as_deref(), Some("2026-12-03T08:00:00Z"));
        let empty = &walk[1];
        assert!(!empty.is_file);
        assert_eq!(empty.size, 0);
        assert_eq!(walk[2].modified.as_deref(), Some("2026-12-03T08:00:01Z"));
        assert_eq!(walk[5].modified, None);

        // Cursors are deterministic continuations of the same walk.
        let second = remote
            .list_ordinary(None, &cancel)
            .await
            .unwrap()
            .next
            .unwrap();
        assert_eq!(second.as_str(), "page:2");
        let replay = remote.list_ordinary(Some(second), &cancel).await.unwrap();
        assert_eq!(replay.entries, walk[2..4]);

        // Classification keeps the control namespace out and validates the
        // rest by exact path — including literal Unicode, spaces, `%` and `#`.
        let tree = ordinary_remote::classify_inventory(&walk);
        assert!(tree.conflicts.is_empty());
        assert!(
            !tree
                .files
                .keys()
                .any(|p| p.as_str().starts_with(".hfdrive"))
        );
        assert!(tree.files.contains_key(&path("plain name 100% #é.txt")));
        assert!(tree.directories.contains("Empty"));
    }

    #[tokio::test]
    async fn absence_comes_only_from_a_direct_deletion_never_from_a_listing_gap() {
        let cancel = CancellationToken::new();
        let remote = MemoryRemote::new(10, 4);
        remote.seed("a.txt", b"a", None);
        remote.seed("b.txt", b"b", None);
        remote.seed("c.txt", b"c", None);
        remote.hide("b.txt");

        // The walk completes (no continuation) and still lacks b.txt: a
        // listing gap is never an observed absence.
        let page = remote.list_ordinary(None, &cancel).await.unwrap();
        assert!(page.next.is_none());
        assert!(!page.entries.iter().any(|entry| entry.key == "b.txt"));
        assert!(
            remote
                .observe_ordinary(&path("b.txt"), &cancel)
                .await
                .unwrap()
                .is_some(),
            "a listing gap is never absence; only direct observation says so"
        );

        // A direct deletion through another client is observed as absence at
        // exactly that key.
        remote.direct_delete("a.txt");
        assert!(
            remote
                .observe_ordinary(&path("a.txt"), &cancel)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            remote
                .observe_ordinary(&path("c.txt"), &cancel)
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn zero_byte_reads_deliver_no_chunk_and_streams_stay_bounded() {
        let cancel = CancellationToken::new();
        let remote = MemoryRemote::new(3, 4);
        remote.seed("zero.txt", b"", None);
        remote.seed("big.txt", b"0123456789", Some("stamp"));

        let mut zero = remote
            .open_ordinary(&path("zero.txt"), &cancel)
            .await
            .unwrap();
        assert_eq!(zero.observed().size(), 0);
        assert!(
            zero.next_chunk(&cancel).await.unwrap().is_none(),
            "a zero-byte object ends at once and never produces a chunk"
        );

        let mut big = remote
            .open_ordinary(&path("big.txt"), &cancel)
            .await
            .unwrap();
        let evidence = big.observed().clone();
        assert_eq!(evidence.size(), 10);
        let mut delivered = Vec::new();
        while let Some(chunk) = big.next_chunk(&cancel).await.unwrap() {
            assert!(
                chunk.len() <= 4,
                "every delivery stays inside the chunk bound"
            );
            delivered.extend_from_slice(&chunk);
        }
        assert_eq!(delivered, b"0123456789");

        // The evidence belongs to the exact content version that was read.
        let object = remote
            .observe_ordinary(&path("big.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(object.validator, evidence.etag().as_str());
        assert_eq!(object.size, 10);
    }

    #[tokio::test]
    async fn guarded_writes_refuse_races_and_carry_matched_destination_evidence() {
        let cancel = CancellationToken::new();
        let temp = tempfile::tempdir().unwrap();
        let remote = MemoryRemote::new(3, 4);
        remote.seed("x.txt", b"old", None);
        let source = snapshot(temp.path(), "new.bin", b"new bytes");

        // Create refuses a present key and leaves its bytes untouched.
        let outcome = remote
            .write_ordinary(&path("x.txt"), OrdinaryGuard::Create, &source, &cancel)
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::PreconditionFailed);
        assert_eq!(
            remote.bytes_of("x.txt").unwrap(),
            Bytes::from_static(b"old")
        );

        // Replace under a stale validator refuses too: there is no unguarded
        // fallback anywhere in the surface.
        let stale = OpaqueEtag::new("\"mem-0\"".to_owned()).unwrap();
        let outcome = remote
            .write_ordinary(
                &path("x.txt"),
                OrdinaryGuard::Replace(stale),
                &source,
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::PreconditionFailed);
        assert_eq!(
            remote.bytes_of("x.txt").unwrap(),
            Bytes::from_static(b"old")
        );

        // Replace under the directly observed validator commits with matched
        // destination evidence.
        let observed = remote
            .observe_ordinary(&path("x.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();
        let expected = OpaqueEtag::new(observed.validator.clone()).unwrap();
        let outcome = remote
            .write_ordinary(
                &path("x.txt"),
                OrdinaryGuard::Replace(expected),
                &source,
                &cancel,
            )
            .await
            .unwrap();
        match outcome {
            OrdinaryWriteOutcome::Committed(object) => {
                assert_eq!(object.size, b"new bytes".len() as u64);
                assert_ne!(object.validator, observed.validator);
            }
            other => panic!("guarded replace must commit with evidence, got {other:?}"),
        }
        assert_eq!(
            remote.bytes_of("x.txt").unwrap(),
            Bytes::from_static(b"new bytes")
        );

        // Creation at an absent key commits with its evidence too.
        let outcome = remote
            .write_ordinary(&path("y.txt"), OrdinaryGuard::Create, &source, &cancel)
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            OrdinaryWriteOutcome::Committed(object) if object.size == b"new bytes".len() as u64
        ));

        // A capture whose file drifted (even to the same length) fails on its
        // digest before any effect.
        std::fs::write(&source.path, b"different").unwrap();
        let error = remote
            .write_ordinary(&path("z.txt"), OrdinaryGuard::Create, &source, &cancel)
            .await
            .unwrap_err();
        assert!(matches!(error, RemoteError::SourceChanged));
        assert!(remote.bytes_of("z.txt").is_none());
    }

    #[tokio::test]
    async fn lost_write_responses_carry_no_evidence_and_settle_by_actual_bytes() {
        let cancel = CancellationToken::new();
        let temp = tempfile::tempdir().unwrap();
        let remote = MemoryRemote::new(3, 4);
        remote.seed("x.txt", b"old", None);
        let source = snapshot(temp.path(), "new.bin", b"new bytes");
        let observed = remote
            .observe_ordinary(&path("x.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();

        remote.lose_next_response();
        let expected = OpaqueEtag::new(observed.validator.clone()).unwrap();
        let outcome = remote
            .write_ordinary(
                &path("x.txt"),
                OrdinaryGuard::Replace(expected),
                &source,
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            OrdinaryWriteOutcome::Ambiguous,
            "a lost answer is never reported committed and carries no evidence"
        );

        // The effect landed; the unknown settles against the destination's
        // actual bytes and one fresh direct observation.
        assert_eq!(
            remote.bytes_of("x.txt").unwrap(),
            Bytes::from_static(b"new bytes")
        );
        let settled = remote
            .observe_ordinary(&path("x.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.size, b"new bytes".len() as u64);
        assert_ne!(
            settled.validator, observed.validator,
            "the destination moved to a fresh validator"
        );
    }

    #[tokio::test]
    async fn sync_record_cas_round_trips_and_never_fabricates_success_evidence() {
        let cancel = CancellationToken::new();
        let remote = MemoryRemote::new(3, 4);
        let first = Bytes::from_static(b"\"revision\":1");
        let second = Bytes::from_static(b"\"revision\":2");

        // A missing record is never a deletion.
        assert!(
            remote
                .read_sync_record(&path("photos/cat.jpg"), &cancel)
                .await
                .unwrap()
                .is_none()
        );

        // Create lands, but the bare control answer carries no destination
        // evidence, so the success surfaces as Ambiguous and settles against
        // the record object's exact bytes.
        let outcome = remote
            .write_sync_record(
                &path("photos/cat.jpg"),
                OrdinaryGuard::Create,
                first.clone(),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::Ambiguous);
        let settled = remote
            .read_sync_record(&path("photos/cat.jpg"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(settled.bytes, first);
        let validator = settled
            .validator
            .expect("a supplemental read carries the record validator");

        // A second creation loses its guard; a stale replacement loses too and
        // the record bytes stay untouched.
        let outcome = remote
            .write_sync_record(
                &path("photos/cat.jpg"),
                OrdinaryGuard::Create,
                second.clone(),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::PreconditionFailed);
        let stale = OpaqueEtag::new("\"mem-0\"".to_owned()).unwrap();
        let outcome = remote
            .write_sync_record(
                &path("photos/cat.jpg"),
                OrdinaryGuard::Replace(stale),
                second.clone(),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::PreconditionFailed);
        let unchanged = remote
            .read_sync_record(&path("photos/cat.jpg"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.bytes, first);

        // Replace under the preserved validator advances the record.
        let outcome = remote
            .write_sync_record(
                &path("photos/cat.jpg"),
                OrdinaryGuard::Replace(validator),
                second.clone(),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::Ambiguous);
        let advanced = remote
            .read_sync_record(&path("photos/cat.jpg"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(advanced.bytes, second);
        assert!(advanced.validator.is_some());

        // Special-character paths round-trip through the entry grammar.
        let special = path("team/.hfdrive/100% #é.txt");
        let outcome = remote
            .write_sync_record(&special, OrdinaryGuard::Create, first.clone(), &cancel)
            .await
            .unwrap();
        assert_eq!(outcome, OrdinaryWriteOutcome::Ambiguous);
        assert_eq!(
            remote
                .read_sync_record(&special, &cancel)
                .await
                .unwrap()
                .unwrap()
                .bytes,
            first
        );
    }

    #[tokio::test]
    async fn read_only_dispatches_zero_writes_and_fails_explicitly() {
        let cancel = CancellationToken::new();
        let temp = tempfile::tempdir().unwrap();
        let remote = MemoryRemote::read_only(3, 4);
        remote.seed("x.txt", b"old", Some("stamp"));
        remote.seed_record(&path("x.txt"), b"\"revision\":1");
        let source = snapshot(temp.path(), "new.bin", b"new bytes");

        // Drift/adoption beyond the native listing fails explicitly...
        assert!(matches!(
            remote.observe_ordinary(&path("x.txt"), &cancel).await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            remote.open_ordinary(&path("x.txt"), &cancel).await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            remote
                .write_ordinary(&path("x.txt"), OrdinaryGuard::Create, &source, &cancel)
                .await,
            Err(RemoteError::ReadOnly)
        ));
        assert!(matches!(
            remote
                .write_sync_record(
                    &path("x.txt"),
                    OrdinaryGuard::Create,
                    Bytes::from_static(b"x"),
                    &cancel
                )
                .await,
            Err(RemoteError::ReadOnly)
        ));

        // ...and zero writes are ever dispatched.
        assert_eq!(remote.write_count(), 0);
        assert_eq!(
            remote.bytes_of("x.txt").unwrap(),
            Bytes::from_static(b"old")
        );

        // Native listing and record reads keep working; the record read
        // carries no fabricated validator.
        let page = remote.list_ordinary(None, &cancel).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        let record = remote
            .read_sync_record(&path("x.txt"), &cancel)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.bytes, Bytes::from_static(b"\"revision\":1"));
        assert!(
            record.validator.is_none(),
            "a native-only read never fabricates a validator"
        );
    }
}
