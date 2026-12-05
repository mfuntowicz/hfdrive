//! Explicitly credentialed HF S3 transport for managed `HEAD` CAS and probes.
//!
//! Configuration is fixed: endpoint `https://<canonical-namespace>.s3.hf.co`,
//! bare bucket name, signing region `us-east-1`, path-style addressing, request
//! and response checksums `WhenRequired`, `BehaviorVersion::latest()`, the AWS
//! SDK's supported default connector, and an explicitly supplied credential
//! pair — never ambient credential discovery. Exactly one dispatch attempt runs
//! per call (retries are disabled); signed requests never follow redirects, and
//! any 3xx answer is a contract violation.
//!
//! Key scope: reads cover the managed `HEAD`, the immutable metadata records
//! (ancestry/coherence), owned probe keys, owned sync control records and
//! ordinary user objects. Writes cover the managed `HEAD`, owned probe
//! records, owned sync control records and ordinary user objects — every one
//! of them guarded: creation exactly once with `If-None-Match: *`,
//! replacement only with `If-Match` on a strong validator directly observed
//! from the same destination. Immutable metadata and payload bytes are
//! produced through the native Xet path, never through this transport.
//!
//! Ordinary user objects are addressed by their exact literal bucket keys
//! ([`OrdinaryPath`]); the internal managed-key grammar is never applied to
//! them. There is deliberately **no ordinary DELETE or rename-cleanup
//! method**: the service offers no destination guard for deletion, so callers
//! leave the existing bytes untouched and surface the exact remaining manual
//! action (for example, publish the safe new name first, then ask the user to
//! remove the old one in the Hub). An unchanged old name awaiting that manual
//! removal is never re-imported.

use aws_sdk_s3::error::SdkError;
use aws_sdk_s3::operation::get_object::GetObjectOutput;
use aws_sdk_s3::primitives::{ByteStream, Length};
use aws_sdk_s3::{
    Client,
    config::{
        BehaviorVersion, Credentials, Region, RequestChecksumCalculation,
        ResponseChecksumValidation, retry::RetryConfig,
    },
};
use base64::Engine as _;
use bytes::Bytes;
use hfdrive_core::ids::{CommitId, VersionId};
use hfdrive_core::storage::{
    DriveBinding, ImmutableKey, OrdinaryPath, RelativeKey, RemotePrefix, Sha256Digest,
    StableSnapshot,
};
use hfdrive_hf::wire_budget::{Direction, WireBudget};
use hfdrive_hf::{NativeError, NativeLease};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::num::NonZeroUsize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::binding::{AccountIdentity, PublicationBinding};
use crate::credentials::SupplementalCredentialRecord;
use crate::{OpaqueEtag, PublicationError, PublishOutcome};

/// Managed `HEAD` bound (also used for version records).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Immutable version record bound.
pub const MAX_VERSION_BYTES: usize = 16 * 1024;
/// Immutable catalog page bound.
pub const MAX_CATALOG_BYTES: usize = 256 * 1024;
/// Immutable commit record bound.
pub const MAX_COMMIT_BYTES: usize = 1024 * 1024;
/// Owned probe record bound ("tiny publication records").
pub const MAX_PROBE_RECORD_BYTES: usize = 16 * 1024;
/// Bound for one versioned sync control record (the durable setup binding).
pub const MAX_CONTROL_RECORD_BYTES: usize = 16 * 1024;
/// Bound for one probe verification read (covers the deterministic probe file).
pub const MAX_PROBE_READ_BYTES: usize = 64 * 1024 * 1024;

/// Managed `HEAD` body; construction enforces the format bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeadRecord(Bytes);

impl HeadRecord {
    /// Wraps a `HEAD` body, rejecting anything over [`MAX_HEAD_BYTES`].
    pub fn new(bytes: impl Into<Bytes>) -> Result<Self, PublicationError> {
        let bytes = bytes.into();
        if bytes.len() > MAX_HEAD_BYTES {
            return Err(PublicationError::RecordTooLarge);
        }
        Ok(Self(bytes))
    }
    /// The record body.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Body length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the record is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Owned probe record body; construction enforces the probe bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeRecord(Bytes);

impl ProbeRecord {
    /// Wraps a probe record body, rejecting anything over [`MAX_PROBE_RECORD_BYTES`].
    pub fn new(bytes: impl Into<Bytes>) -> Result<Self, PublicationError> {
        let bytes = bytes.into();
        if bytes.len() > MAX_PROBE_RECORD_BYTES {
            return Err(PublicationError::RecordTooLarge);
        }
        Ok(Self(bytes))
    }
    /// The record body.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Body length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the record is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Owned sync control record body (the durable versioned setup binding);
/// construction enforces the control-record bound.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlRecord(Bytes);

impl ControlRecord {
    /// Wraps a control record body, rejecting anything over
    /// [`MAX_CONTROL_RECORD_BYTES`].
    pub fn new(bytes: impl Into<Bytes>) -> Result<Self, PublicationError> {
        let bytes = bytes.into();
        if bytes.len() > MAX_CONTROL_RECORD_BYTES {
            return Err(PublicationError::RecordTooLarge);
        }
        Ok(Self(bytes))
    }
    /// The record body.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Body length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the record is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One bounded GET result: body plus the ETag from the same response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedRecord {
    etag: OpaqueEtag,
    body: Bytes,
}

impl BoundedRecord {
    /// Wraps one already-validated bounded body with the strong validator
    /// preserved from its response. Store implementations (including test
    /// fixtures) construct records through this entry point.
    pub fn from_parts(etag: OpaqueEtag, body: Bytes) -> Self {
        Self { etag, body }
    }
    /// The strong validator preserved from this very response.
    pub fn etag(&self) -> &OpaqueEtag {
        &self.etag
    }
    /// The bounded body.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    /// Body length in bytes.
    pub fn len(&self) -> usize {
        self.body.len()
    }
    /// Whether the body is empty.
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
    }
    /// Consumes the record into its body bytes.
    pub fn into_body(self) -> Bytes {
        self.body
    }
}

/// Immutable metadata record addressable by bounded S3 reads.
///
/// Metadata bytes are written through the native Xet path; this transport only
/// reads them back for ancestry and coherence checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataRecord {
    /// `versions/<id>.json`.
    Version(VersionId),
    /// `catalog/<sha256>.json`.
    Catalog(Sha256Digest),
    /// `commits/<id>.json`.
    Commit(CommitId),
}

impl MetadataRecord {
    /// The format bound for this record kind.
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Version(_) => MAX_VERSION_BYTES,
            Self::Catalog(_) => MAX_CATALOG_BYTES,
            Self::Commit(_) => MAX_COMMIT_BYTES,
        }
    }

    pub(crate) fn key(self, prefix: &RemotePrefix) -> RelativeKey {
        prefix.immutable_key(match self {
            Self::Version(id) => ImmutableKey::Version(id),
            Self::Catalog(id) => ImmutableKey::Catalog(id),
            Self::Commit(id) => ImmutableKey::Commit(id),
        })
    }
}

/// A key inside one owned probe namespace (`.hfdrive/probes/<run-id>/<name>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeKey {
    run_id: Uuid,
    key: RelativeKey,
}

impl ProbeKey {
    /// The owned probe namespace of one run: `.hfdrive/probes/<run-id>`, taken
    /// from `RemotePrefix::probe`. This is the single key grammar behind native
    /// bindings, S3 requests, journal rows, ownership checks and exact-key
    /// cleanup.
    pub fn prefix(run_id: Uuid) -> Result<RemotePrefix, PublicationError> {
        RemotePrefix::probe(run_id).map_err(|_| PublicationError::KeyOutOfScope)
    }

    /// Builds and validates `.hfdrive/probes/<run-id>/<name>`.
    ///
    /// The name follows canonical bucket-relative key rules (it may address one
    /// nested path such as `objects/<upload-uuid>`); traversal, empty segments
    /// and reserved octets are rejected as out of scope.
    pub fn new(run_id: Uuid, name: &str) -> Result<Self, PublicationError> {
        let prefix = Self::prefix(run_id)?;
        let key = prefix
            .key(name)
            .map_err(|_| PublicationError::KeyOutOfScope)?;
        Ok(Self { run_id, key })
    }

    /// Verifies a full key is exactly `.hfdrive/probes/<run-id>/<name>` of this
    /// run and returns its name segment — the inverse of [`ProbeKey::new`].
    /// Anything else, including keys of the retired root-level probe
    /// namespace, is rejected.
    pub fn owned_name(run_id: Uuid, full: &str) -> Option<&str> {
        let prefix = Self::prefix(run_id).ok()?;
        let name = full.strip_prefix(prefix.as_str())?.strip_prefix('/')?;
        Self::new(run_id, name).ok().map(|_| name)
    }

    /// The owning probe run.
    pub fn run_id(&self) -> Uuid {
        self.run_id
    }
    /// The full bucket-relative key.
    pub fn as_str(&self) -> &str {
        self.key.as_str()
    }
    /// The same full key for native request binding.
    pub fn relative(&self) -> &RelativeKey {
        &self.key
    }
}

/// A key of the owned sync bookkeeping namespace `.hfdrive/sync/`: the durable
/// versioned setup binding `sync/binding.json` and per-path entry records
/// `sync/entries/<path-hash>.json` ([`ControlKey::path_entry`]). This is the
/// single key grammar behind native reads, S3 requests and ownership checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlKey {
    key: RelativeKey,
}

impl ControlKey {
    /// The one durable versioned workspace binding record
    /// `.hfdrive/sync/binding.json`.
    pub fn binding() -> Self {
        Self::new("sync/binding.json").expect("the binding record is a valid control name")
    }

    /// The per-path sync entry record of one exact ordinary path:
    /// `sync/entries/<path-hash>.json`, where the path-hash is the SHA-256 of
    /// the path's exact literal UTF-8 bytes in canonical lowercase hex.
    ///
    /// This is the single derivation shared by native reads, S3 requests,
    /// journals and ownership checks: literal Unicode, spaces, `%` and `#`
    /// address their records without any key-grammar ambiguity. The entry
    /// record itself re-checks the original path and binding, and it advances
    /// only under per-path CAS ([`S3Transport::replace_control`]).
    pub fn path_entry(path: &OrdinaryPath) -> Self {
        Self::entry(&Sha256Digest::of(path.as_str().as_bytes()))
    }

    /// The per-path entry record of one already-derived path hash.
    pub fn entry(hash: &Sha256Digest) -> Self {
        Self::new(&format!("sync/entries/{hash}.json"))
            .expect("a canonical lowercase path hash is a valid entry name")
    }

    /// Builds and validates `.hfdrive/sync/<name>` from the exact bookkeeping
    /// grammar. Traversal, empty segments, foreign record shapes and reserved
    /// octets are rejected as out of scope.
    pub fn new(name: &str) -> Result<Self, PublicationError> {
        if !is_control_name(name) {
            return Err(PublicationError::KeyOutOfScope);
        }
        let key = RemotePrefix::workspace()
            .key(name)
            .map_err(|_| PublicationError::KeyOutOfScope)?;
        Ok(Self { key })
    }

    /// Verifies a full key is exactly `.hfdrive/sync/<name>` of the known
    /// bookkeeping grammar and returns its name segment — the inverse of
    /// [`ControlKey::new`]. Anything else is rejected.
    pub fn owned_name(full: &str) -> Option<&str> {
        let name = full
            .strip_prefix(RemotePrefix::workspace().as_str())?
            .strip_prefix('/')?;
        Self::new(name).ok().map(|_| name)
    }

    /// The full bucket-relative key.
    pub fn as_str(&self) -> &str {
        self.key.as_str()
    }
    /// The same full key for native request binding.
    pub fn relative(&self) -> &RelativeKey {
        &self.key
    }
}

/// The exact sync bookkeeping grammar below `.hfdrive/sync/`.
fn is_control_name(name: &str) -> bool {
    name == "sync/binding.json" || is_entry_name(name)
}

/// The exact per-path entry grammar `sync/entries/<path-hash>.json`: the
/// path-hash is one canonical lowercase SHA-256 hex spelling (the derivation
/// in [`ControlKey::path_entry`]). Any other name — shorter or longer hashes,
/// uppercase hex, other extensions, nesting — is not a sync control key.
fn is_entry_name(name: &str) -> bool {
    match name
        .strip_prefix("sync/entries/")
        .and_then(|rest| rest.strip_suffix(".json"))
    {
        Some(hash) => {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

/// The only conditional-write targets: create via `If-None-Match: *`, replace
/// via exactly one `If-Match` with a preserved strong validator.
enum Precondition<'a> {
    Create,
    Replace(&'a OpaqueEtag),
}

// ---- ordinary user objects ----

/// Typed direct observation of one ordinary user object at its exact literal
/// bucket key: the size and the strong entity tag of one `HEAD`/`GET` answer.
/// The validator is opaque — never a content hash — and is the only value an
/// `If-Match` replacement of this destination may carry. A missing or weak
/// validator is [`PublicationError::InvalidResponse`]: an observation is
/// never invented.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrdinaryObservation {
    key: OrdinaryPath,
    size: u64,
    etag: OpaqueEtag,
}

impl OrdinaryObservation {
    /// The wire entry point: one `HEAD`/`GET` answer about `key`.
    /// `content_length` must be present and nonnegative, and `raw_etag` must
    /// be a strong quoted entity tag exactly as answered (RFC 9110
    /// `opaque-tag`); missing, weak or malformed validators are refused
    /// rather than weakened. A zero size is a first-class observation.
    pub fn from_head(
        key: OrdinaryPath,
        content_length: Option<i64>,
        raw_etag: Option<String>,
    ) -> Result<Self, PublicationError> {
        let size = match content_length {
            Some(length) if length >= 0 => length as u64,
            _ => return Err(PublicationError::InvalidResponse),
        };
        let etag = OpaqueEtag::new(raw_etag.ok_or(PublicationError::InvalidResponse)?)?;
        Ok(Self { key, size, etag })
    }

    /// Typed parts for answers whose validator is already strong
    /// ([`OpaqueEtag`] construction rejects everything else).
    pub fn from_parts(key: OrdinaryPath, size: u64, etag: OpaqueEtag) -> Self {
        Self { key, size, etag }
    }

    /// The exact literal bucket key observed.
    pub fn key(&self) -> &OrdinaryPath {
        &self.key
    }
    /// The object size in bytes exactly as answered (zero is valid).
    pub fn size(&self) -> u64 {
        self.size
    }
    /// The strong validator preserved from this very response.
    pub fn etag(&self) -> &OpaqueEtag {
        &self.etag
    }
}

/// The outcome of one conditional ordinary write plus the destination
/// evidence the service confirmed with it.
///
/// `Committed` always carries evidence — the transport never claims success
/// from an unmatched destination. An answer that did not identify the
/// destination with a strong validator is [`PublishOutcome::Ambiguous`] with
/// no evidence; the caller settles it against destination evidence
/// ([`OrdinaryTransport::observe`] / [`verify_ordinary`]) before recording
/// anything.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrdinaryWrite {
    outcome: PublishOutcome,
    evidence: Option<OrdinaryObservation>,
}

impl OrdinaryWrite {
    /// Combines one service answer with its destination evidence.
    /// `Committed` without evidence is downgraded to `Ambiguous`; a
    /// precondition failure or uncertainty carries no evidence.
    pub fn from_answer(answer: PublishOutcome, evidence: Option<OrdinaryObservation>) -> Self {
        match (answer, evidence) {
            (PublishOutcome::Committed, Some(evidence)) => Self {
                outcome: PublishOutcome::Committed,
                evidence: Some(evidence),
            },
            (PublishOutcome::Committed, None) => Self {
                outcome: PublishOutcome::Ambiguous,
                evidence: None,
            },
            (outcome, _) => Self {
                outcome,
                evidence: None,
            },
        }
    }

    /// The three-valued outcome: `Committed`, `PreconditionFailed` or
    /// `Ambiguous` (dispatched but unanswered — resolve before settling).
    pub fn outcome(&self) -> PublishOutcome {
        self.outcome
    }

    /// Destination evidence; present exactly when the outcome is `Committed`.
    pub fn evidence(&self) -> Option<&OrdinaryObservation> {
        self.evidence.as_ref()
    }
}

/// Splits wire chunks into deliveries of at most `bound` bytes without
/// buffering more than one wire chunk: every delivery is a zero-copy
/// `Bytes` slice of the wire chunk it came from.
struct ChunkSplitter {
    bound: usize,
    pending: Option<Bytes>,
}

impl ChunkSplitter {
    fn new(bound: usize) -> Self {
        Self {
            bound,
            pending: None,
        }
    }

    /// Buffers one wire chunk. Empty chunks carry no bytes and are dropped.
    fn feed(&mut self, wire: Bytes) {
        if wire.is_empty() {
            return;
        }
        debug_assert!(
            self.pending.is_none(),
            "one wire chunk is drained before the next arrives"
        );
        self.pending = Some(wire);
    }

    /// The next bounded delivery from the buffered chunk, if any.
    fn next_piece(&mut self) -> Option<Bytes> {
        let pending = self.pending.as_mut()?;
        let piece = pending.split_to(pending.len().min(self.bound));
        if pending.is_empty() {
            self.pending = None;
        }
        Some(piece)
    }
}

/// Bounded chunk source over the exact content version of one ordinary
/// object. The evidence is captured from the very response that carries the
/// bytes, and a body that does not match that evidence is
/// [`PublicationError::InvalidResponse`], never a quiet success.
pub trait OrdinaryChunks: Send {
    /// The destination evidence of the streamed content version.
    fn observed(&self) -> &OrdinaryObservation;

    /// Next bounded chunk, `None` at the exact end of the object.
    fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<Bytes>, PublicationError>> + Send;
}

/// One ordinary-object `GET` delivered in bounded, budget-metered chunks of
/// at most `chunk_bound` bytes; the body is never buffered whole. Zero-byte
/// objects end at once (no chunk is ever produced), and large objects stream
/// to completion under the shared wire budget.
pub struct OrdinaryRead {
    observed: OrdinaryObservation,
    body: ByteStream,
    budget: WireBudget,
    splitter: ChunkSplitter,
    delivered: u64,
    finished: bool,
}

impl OrdinaryRead {
    async fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<Bytes>, PublicationError> {
        loop {
            if let Some(piece) = self.splitter.next_piece() {
                return Ok(Some(piece));
            }
            if self.finished {
                return Ok(None);
            }
            let wire = {
                let next = self.body.next();
                tokio::pin!(next);
                tokio::select! {
                    biased;
                    item = &mut next => item,
                    () = cancel.cancelled() => return Err(PublicationError::Cancelled),
                }
            };
            match wire {
                Some(Ok(chunk)) => {
                    // Count and pace the encoded body chunk at the transport
                    // boundary against the shared wire budget before it is
                    // buffered for delivery.
                    let gate = self.budget.gate(Direction::Download, chunk.len() as u64);
                    tokio::select! {
                        biased;
                        () = gate => {}
                        () = cancel.cancelled() => return Err(PublicationError::Cancelled),
                    }
                    self.delivered = self.delivered.saturating_add(chunk.len() as u64);
                    if self.delivered > self.observed.size {
                        // More bytes than the destination evidence: the body
                        // does not belong to the observed content version.
                        return Err(PublicationError::InvalidResponse);
                    }
                    self.splitter.feed(chunk);
                }
                Some(Err(_)) => return Err(PublicationError::Transport),
                None => {
                    self.finished = true;
                    if self.delivered != self.observed.size {
                        // A truncated body is never delivered as the observed
                        // destination content.
                        return Err(PublicationError::InvalidResponse);
                    }
                    return Ok(None);
                }
            }
        }
    }
}

impl OrdinaryChunks for OrdinaryRead {
    fn observed(&self) -> &OrdinaryObservation {
        &self.observed
    }

    fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<Bytes>, PublicationError>> + Send {
        OrdinaryRead::next_chunk(self, cancel)
    }
}

/// Ordinary-object transport seam for the sync engine.
///
/// Production implementation: [`S3Transport`] (see the impl below). The seam
/// exists so the exact production behavior — typed direct observation,
/// guarded conditional writes with three-valued outcomes and destination
/// evidence, bounded streamed reads — is deterministically testable.
/// Implementations do no authorization of their own beyond the dispatch-time
/// lease gate; the caller verifies fresh native resource permission before
/// every transaction. Every write is guarded by construction (creation with
/// `If-None-Match: *`, replacement with `If-Match` on a directly observed
/// strong validator) and there is deliberately no delete or rename-cleanup
/// method — see the module docs.
pub trait OrdinaryTransport: Send + Sync {
    /// The bounded chunk source produced by [`Self::open`].
    type Read: OrdinaryChunks;

    /// Typed direct observation of one ordinary key. An unoccupied key is
    /// [`PublicationError::Absent`] — observed absence at this instant, never
    /// a deletion.
    fn observe(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryObservation, PublicationError>> + Send;

    /// Whole-object `GET` streamed in bounded chunks of at most
    /// `chunk_bound` bytes.
    fn open(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        chunk_bound: NonZeroUsize,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Self::Read, PublicationError>> + Send;

    /// Guarded creation at an absent key (`If-None-Match: *`, exactly one
    /// attempt). The bytes stream from the caller's flushed stable capture;
    /// a present destination is [`PublishOutcome::PreconditionFailed`] and is
    /// never overwritten.
    fn create(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWrite, PublicationError>> + Send;

    /// Guarded replacement of a known destination (exactly one `If-Match` on
    /// the strong validator directly observed from it). A validator that no
    /// longer matches is [`PublishOutcome::PreconditionFailed`] and the
    /// existing bytes are left untouched. There is no unguarded fallback and
    /// no native add/copy path.
    fn replace(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        expected: &OpaqueEtag,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWrite, PublicationError>> + Send;
}

/// The caller-seam verification of one ordinary destination: streams the
/// content version at `key` in bounded chunks and checks its actual size and
/// SHA-256 against the caller's capture record (`expected_size`,
/// `expected_sha256`). This is where actual size/digest verification lives;
/// the transport itself never claims success from an unmatched destination.
///
/// * `Err(PublicationError::Absent)`: the key is not occupied right now.
/// * `Ok(None)`: the destination holds different bytes (size or digest
///   disagrees) — the caller keeps both versions and surfaces the conflict.
/// * `Ok(Some(observation))`: exact match; the observation carries the strong
///   validator to record as the last-agreed destination state.
pub async fn verify_ordinary<T: OrdinaryTransport>(
    transport: &T,
    lease: &NativeLease,
    key: &OrdinaryPath,
    expected_size: u64,
    expected_sha256: &Sha256Digest,
    cancel: &CancellationToken,
) -> Result<Option<OrdinaryObservation>, PublicationError> {
    let chunk_bound = NonZeroUsize::new(1024 * 1024).expect("1 MiB is a nonzero bound");
    let mut read = transport.open(lease, key, chunk_bound, cancel).await?;
    let observed = read.observed().clone();
    if observed.size() != expected_size {
        // Size disagreement already proves different bytes; nothing is read.
        return Ok(None);
    }
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    while let Some(chunk) = read.next_chunk(cancel).await? {
        total = total.saturating_add(chunk.len() as u64);
        hasher.update(&chunk);
    }
    if total != expected_size {
        // Delivered bytes do not match the destination evidence.
        return Err(PublicationError::InvalidResponse);
    }
    let digest = Sha256Digest::from_bytes(hasher.finalize().into());
    Ok((digest == *expected_sha256).then_some(observed))
}

/// Explicitly credentialed S3 transport bound to one managed drive prefix.
///
/// Immutable after construction: the supplied [`DriveBinding`] is validated
/// once against the verified issuer/subject and the supplemental credential
/// record, and no mutator exists. Every dispatch revalidates the live
/// [`NativeLease`] (authorization epoch and account identity) and requires its
/// account to match the bound account key. That gate is an epoch check only —
/// the caller must verify current native resource authorization before every
/// publication transaction.
pub struct S3Transport {
    client: Client,
    binding: PublicationBinding,
    budget: WireBudget,
}

impl S3Transport {
    /// Binds the transport after cross-validating binding, identity and credentials.
    ///
    /// Agreement required: binding account key equals
    /// `sha256(issuer || 0x00 || subject)`, and the credential record's context
    /// matches issuer, subject, account key, owner, bucket, workspace and
    /// prefix exactly. `budget` must be the provider's shared wire budget — the
    /// same instance metering the native/Xet boundaries — so S3 request and
    /// response bodies count and pace against the one transfer budget.
    pub fn bind(
        binding: &DriveBinding,
        account: &AccountIdentity<'_>,
        record: &SupplementalCredentialRecord,
        budget: WireBudget,
    ) -> Result<Self, PublicationError> {
        let binding = PublicationBinding::new(binding, account)?;
        binding.matches_record(record)?;
        let credentials = Credentials::new(
            record.key_id(),
            record.secret_key(),
            None,
            None,
            "hfdrive-supplemental",
        );
        let endpoint = format!(
            "https://{}.s3.hf.co",
            binding.address().owner_namespace().as_str()
        );
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .endpoint_url(endpoint)
            .force_path_style(true)
            .credentials_provider(credentials)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            .retry_config(RetryConfig::disabled())
            .build();
        Ok(Self {
            client: Client::from_conf(config),
            binding,
            budget,
        })
    }

    /// The immutable binding this transport serves.
    pub fn binding(&self) -> &PublicationBinding {
        &self.binding
    }

    /// One bounded GET of the managed `HEAD`; body and ETag come from one response.
    pub async fn read_head(
        &self,
        lease: &NativeLease,
        cancel: &CancellationToken,
    ) -> Result<BoundedRecord, PublicationError> {
        self.get_bounded(
            lease,
            self.binding.head_key().as_str(),
            MAX_HEAD_BYTES,
            cancel,
        )
        .await
    }

    /// One bounded GET of an immutable metadata record (ancestry/coherence).
    pub async fn read_metadata(
        &self,
        lease: &NativeLease,
        record: MetadataRecord,
        cancel: &CancellationToken,
    ) -> Result<BoundedRecord, PublicationError> {
        let key = record.key(self.binding.prefix());
        self.get_bounded(lease, key.as_str(), record.max_bytes(), cancel)
            .await
    }

    /// Conditional creation of the managed `HEAD` (`If-None-Match: *`, one attempt).
    pub async fn create_head(
        &self,
        lease: &NativeLease,
        body: HeadRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        self.put_conditional(
            lease,
            self.binding.head_key().as_str(),
            Precondition::Create,
            body.0,
            MAX_HEAD_BYTES,
            cancel,
        )
        .await
    }

    /// Conditional replacement of the managed `HEAD` (exactly one `If-Match` PUT).
    pub async fn replace_head(
        &self,
        lease: &NativeLease,
        expected: &OpaqueEtag,
        body: HeadRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        self.put_conditional(
            lease,
            self.binding.head_key().as_str(),
            Precondition::Replace(expected),
            body.0,
            MAX_HEAD_BYTES,
            cancel,
        )
        .await
    }

    /// One bounded GET of an owned sync control record; body and ETag come
    /// from one response. An absent record is [`PublicationError::Absent`].
    pub async fn read_control(
        &self,
        lease: &NativeLease,
        key: &ControlKey,
        cancel: &CancellationToken,
    ) -> Result<BoundedRecord, PublicationError> {
        Self::owned_control(key)?;
        self.get_bounded(lease, key.as_str(), MAX_CONTROL_RECORD_BYTES, cancel)
            .await
    }

    /// Conditional creation of an owned sync control record
    /// (`If-None-Match: *`, exactly one attempt).
    ///
    /// There is no unconditional put. The setup binding created here is final:
    /// a racing winner is joined after a fresh review, never overwritten.
    /// Per-path entry records advance afterwards only under per-path CAS
    /// ([`Self::replace_control`]).
    pub async fn create_control(
        &self,
        lease: &NativeLease,
        key: &ControlKey,
        body: ControlRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        Self::owned_control(key)?;
        self.put_conditional(
            lease,
            key.as_str(),
            Precondition::Create,
            body.0,
            MAX_CONTROL_RECORD_BYTES,
            cancel,
        )
        .await
    }

    fn owned_control(key: &ControlKey) -> Result<(), PublicationError> {
        if ControlKey::owned_name(key.as_str()).is_some() {
            Ok(())
        } else {
            Err(PublicationError::KeyOutOfScope)
        }
    }

    /// Conditional replacement of one owned per-path sync entry record
    /// (exactly one `If-Match` with the strong validator directly observed
    /// from the same record). This is the per-path CAS for
    /// `.hfdrive/sync/entries/<path-hash>.json` records; the setup binding
    /// `sync/binding.json` is established by [`Self::create_control`] only
    /// and is never replaced — a racing initializer joins the verified winner
    /// after a fresh review.
    pub async fn replace_control(
        &self,
        lease: &NativeLease,
        key: &ControlKey,
        expected: &OpaqueEtag,
        body: ControlRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        Self::owned_entry(key)?;
        self.put_conditional(
            lease,
            key.as_str(),
            Precondition::Replace(expected),
            body.0,
            MAX_CONTROL_RECORD_BYTES,
            cancel,
        )
        .await
    }

    /// Only per-path entry records advance under CAS; the binding is final.
    fn owned_entry(key: &ControlKey) -> Result<(), PublicationError> {
        match ControlKey::owned_name(key.as_str()) {
            Some(name) if is_entry_name(name) => Ok(()),
            _ => Err(PublicationError::KeyOutOfScope),
        }
    }

    /// Typed direct observation of one ordinary user object: `HEAD` metadata
    /// (size plus the strong validator of the same answer). An unoccupied key
    /// is [`PublicationError::Absent`] — observed absence at this instant,
    /// never a deletion.
    pub async fn observe_ordinary(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryObservation, PublicationError> {
        self.begin(lease, cancel)?;
        let request = self
            .client
            .head_object()
            .bucket(self.binding.address().bucket_name().as_str())
            .key(key.as_str())
            .send();
        let output = match race_attempt(cancel, async move {
            request
                .await
                .map_err(|err| classify_read_verdict(verdict_of(&err)))
        })
        .await?
        {
            Some(output) => output,
            // Reads have no remote effect; a cancelled observation is simply cancelled.
            None => return Err(PublicationError::Cancelled),
        };
        OrdinaryObservation::from_head(key.clone(), output.content_length, output.e_tag)
    }

    /// One whole-object `GET` of an ordinary user object, delivered in
    /// bounded, budget-metered chunks of at most `chunk_bound` bytes and never
    /// buffered whole. The answer's size and strong validator are captured
    /// before the first chunk is delivered; a body that does not match that
    /// evidence is [`PublicationError::InvalidResponse`], never quiet success.
    pub async fn open_ordinary(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        chunk_bound: NonZeroUsize,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryRead, PublicationError> {
        self.begin(lease, cancel)?;
        let request = self
            .client
            .get_object()
            .bucket(self.binding.address().bucket_name().as_str())
            .key(key.as_str())
            .send();
        let output = match race_attempt(cancel, async move {
            request
                .await
                .map_err(|err| classify_read_verdict(verdict_of(&err)))
        })
        .await?
        {
            Some(output) => output,
            // Reads have no remote effect; a cancelled read is simply cancelled.
            None => return Err(PublicationError::Cancelled),
        };
        let observed =
            OrdinaryObservation::from_head(key.clone(), output.content_length, output.e_tag)?;
        Ok(OrdinaryRead {
            observed,
            body: output.body,
            budget: self.budget.clone(),
            splitter: ChunkSplitter::new(chunk_bound.get()),
            delivered: 0,
            finished: false,
        })
    }

    /// Guarded creation of one ordinary user object at its exact literal key
    /// (`If-None-Match: *`, exactly one attempt). Exactly the captured bytes
    /// stream from the caller's flushed stable capture file in bounded reads —
    /// the file is never buffered whole. A present destination is
    /// [`PublishOutcome::PreconditionFailed`] and is never overwritten.
    ///
    /// Actual size/digest verification is the caller seam's job
    /// ([`verify_ordinary`]); this transport never claims success from an
    /// unmatched destination.
    pub async fn create_ordinary(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryWrite, PublicationError> {
        self.put_ordinary(lease, key, source, Precondition::Create, cancel)
            .await
    }

    /// Guarded replacement of one ordinary user object (exactly one
    /// `If-Match` on the strong validator directly observed from this
    /// destination). A validator that no longer matches is
    /// [`PublishOutcome::PreconditionFailed`] and the existing bytes are left
    /// untouched. There is no unguarded fallback and no native add/copy path.
    pub async fn replace_ordinary(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        expected: &OpaqueEtag,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryWrite, PublicationError> {
        self.put_ordinary(lease, key, source, Precondition::Replace(expected), cancel)
            .await
    }

    fn ordinary_source_checksum(source: &StableSnapshot) -> Result<String, PublicationError> {
        let actual = std::fs::metadata(&source.path)
            .map_err(|_| PublicationError::SourceChanged)?
            .len();
        if actual != source.size {
            return Err(PublicationError::SourceChanged);
        }
        Ok(base64::engine::general_purpose::STANDARD.encode(source.sha256.as_bytes()))
    }

    async fn put_ordinary(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        precondition: Precondition<'_>,
        cancel: &CancellationToken,
    ) -> Result<OrdinaryWrite, PublicationError> {
        self.begin(lease, cancel)?;
        let checksum = Self::ordinary_source_checksum(source)?;
        // Count and pace the encoded request body against the shared wire
        // budget before it is dispatched. A cancelled admission means nothing
        // left the process, so `Cancelled` is exact here (uncertainty begins
        // only once the attempt is dispatched).
        let gate = self.budget.gate(Direction::Upload, source.size);
        tokio::select! {
            biased;
            () = gate => {}
            () = cancel.cancelled() => return Err(PublicationError::Cancelled),
        }
        // Exactly the captured bytes stream from the flushed capture file, in
        // bounded reads sized by `buffer_size`, framed by the exact captured
        // length and checked by the service against the captured SHA-256.
        // Local length drift fails before dispatch; same-length drift fails
        // the checksum without a success claim. The caller seam separately
        // verifies actual destination bytes for an ambiguous outcome.
        let body = ByteStream::read_from()
            .path(&source.path)
            .buffer_size(256 * 1024)
            .length(Length::Exact(source.size))
            .build()
            .await
            .map_err(|_| PublicationError::Transport)?;
        let mut request = self
            .client
            .put_object()
            .bucket(self.binding.address().bucket_name().as_str())
            .key(key.as_str())
            .checksum_sha256(checksum)
            .body(body);
        request = match precondition {
            Precondition::Create => request.if_none_match("*"),
            Precondition::Replace(etag) => request.if_match(etag.as_str()),
        };
        let raced = race_attempt(cancel, async move {
            match request.send().await {
                Ok(answer) => Ok(confirmed_destination(answer.e_tag.as_deref())),
                Err(err) => classify_write_verdict(verdict_of(&err)).map(|outcome| (outcome, None)),
            }
        })
        .await?;
        // Cancellation while the single attempt was in flight leaves an
        // accepted mutation uncertain; never report it as rolled back.
        let (outcome, etag) = raced.unwrap_or((PublishOutcome::Ambiguous, None));
        let evidence =
            etag.map(|etag| OrdinaryObservation::from_parts(key.clone(), source.size, etag));
        Ok(OrdinaryWrite::from_answer(outcome, evidence))
    }

    /// The owned probe namespace for one explicit probe run.
    pub fn probe(&self, run_id: Uuid) -> ProbeNamespace<'_> {
        ProbeNamespace {
            transport: self,
            run_id,
        }
    }

    /// Per-dispatch gate: live lease (epoch + account identity), binding
    /// agreement, no early cancellation.
    fn begin(
        &self,
        lease: &NativeLease,
        cancel: &CancellationToken,
    ) -> Result<(), PublicationError> {
        lease.check().map_err(|err| match err {
            NativeError::IdentityMismatch => PublicationError::BindingMismatch,
            NativeError::PermissionDenied => PublicationError::PermissionDenied,
            _ => PublicationError::NeedsSignIn,
        })?;
        if lease.account() != self.binding.account_key() {
            return Err(PublicationError::BindingMismatch);
        }
        if cancel.is_cancelled() {
            return Err(PublicationError::Cancelled);
        }
        Ok(())
    }

    async fn get_bounded(
        &self,
        lease: &NativeLease,
        key: &str,
        bound: usize,
        cancel: &CancellationToken,
    ) -> Result<BoundedRecord, PublicationError> {
        self.begin(lease, cancel)?;
        let request = self
            .client
            .get_object()
            .bucket(self.binding.address().bucket_name().as_str())
            .key(key);
        let request = request.send();
        let output = match race_attempt(cancel, async move {
            request
                .await
                .map_err(|err| classify_read_verdict(verdict_of(&err)))
        })
        .await?
        {
            Some(output) => output,
            // Reads have no remote effect; a cancelled read is simply cancelled.
            None => return Err(PublicationError::Cancelled),
        };
        let GetObjectOutput {
            body,
            content_length,
            e_tag,
            ..
        } = output;
        let etag = OpaqueEtag::new(e_tag.ok_or(PublicationError::InvalidResponse)?)?;
        if content_length.is_some_and(|length| length < 0 || length as usize > bound) {
            return Err(PublicationError::RecordTooLarge);
        }
        let mut body = body;
        let mut collected: Vec<u8> =
            Vec::with_capacity(content_length.unwrap_or(0).clamp(0, bound as i64) as usize);
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|_| PublicationError::Transport)?;
            if collected.len() + chunk.len() > bound {
                return Err(PublicationError::RecordTooLarge);
            }
            // Count and pace the encoded body chunk at the transport boundary
            // against the shared wire budget before buffering it.
            let gate = self.budget.gate(Direction::Download, chunk.len() as u64);
            tokio::select! {
                biased;
                () = gate => {}
                () = cancel.cancelled() => return Err(PublicationError::Cancelled),
            }
            collected.extend_from_slice(&chunk);
            if cancel.is_cancelled() {
                return Err(PublicationError::Cancelled);
            }
        }
        Ok(BoundedRecord {
            etag,
            body: Bytes::from(collected),
        })
    }

    async fn put_conditional(
        &self,
        lease: &NativeLease,
        key: &str,
        precondition: Precondition<'_>,
        body: Bytes,
        bound: usize,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        self.begin(lease, cancel)?;
        if body.len() > bound {
            return Err(PublicationError::RecordTooLarge);
        }
        // Count and pace the encoded request body against the shared wire
        // budget before it is dispatched. A cancelled admission means nothing
        // left the process, so `Cancelled` is exact here (uncertainty begins
        // only once the attempt is dispatched).
        let gate = self.budget.gate(Direction::Upload, body.len() as u64);
        tokio::select! {
            biased;
            () = gate => {}
            () = cancel.cancelled() => return Err(PublicationError::Cancelled),
        }
        let mut request = self
            .client
            .put_object()
            .bucket(self.binding.address().bucket_name().as_str())
            .key(key)
            .body(ByteStream::from(body));
        request = match precondition {
            Precondition::Create => request.if_none_match("*"),
            Precondition::Replace(etag) => request.if_match(etag.as_str()),
        };
        let raced = race_attempt(cancel, async move {
            match request.send().await {
                Ok(answer) => Ok(confirmed_destination(answer.e_tag.as_deref()).0),
                Err(err) => classify_write_verdict(verdict_of(&err)),
            }
        })
        .await?;
        // Cancellation while the single attempt was in flight leaves an
        // accepted mutation uncertain; never report it as rolled back.
        Ok(raced.unwrap_or(PublishOutcome::Ambiguous))
    }
}

impl OrdinaryTransport for S3Transport {
    type Read = OrdinaryRead;

    fn observe(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryObservation, PublicationError>> + Send {
        S3Transport::observe_ordinary(self, lease, key, cancel)
    }

    fn open(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        chunk_bound: NonZeroUsize,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Self::Read, PublicationError>> + Send {
        S3Transport::open_ordinary(self, lease, key, chunk_bound, cancel)
    }

    fn create(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWrite, PublicationError>> + Send {
        S3Transport::create_ordinary(self, lease, key, source, cancel)
    }

    fn replace(
        &self,
        lease: &NativeLease,
        key: &OrdinaryPath,
        source: &StableSnapshot,
        expected: &OpaqueEtag,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<OrdinaryWrite, PublicationError>> + Send {
        S3Transport::replace_ordinary(self, lease, key, source, expected, cancel)
    }
}

/// Owned probe namespace; all keys live under `.hfdrive/probes/<run-id>/`.
///
/// Cleanup deletes exactly the recorded keys of this run — there is no
/// listing, prefix delete or general remote garbage collection.
pub struct ProbeNamespace<'t> {
    transport: &'t S3Transport,
    run_id: Uuid,
}

impl<'t> ProbeNamespace<'t> {
    /// The owning probe run identifier.
    pub fn run_id(&self) -> Uuid {
        self.run_id
    }

    /// A key inside this run's namespace.
    pub fn key(&self, name: &str) -> Result<ProbeKey, PublicationError> {
        ProbeKey::new(self.run_id, name)
    }

    fn owned(&self, key: &ProbeKey) -> Result<(), PublicationError> {
        if key.run_id == self.run_id && ProbeKey::owned_name(self.run_id, key.as_str()).is_some() {
            Ok(())
        } else {
            Err(PublicationError::KeyOutOfScope)
        }
    }

    /// One bounded GET of an owned probe key (record or verification read).
    pub async fn read(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        max_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<BoundedRecord, PublicationError> {
        self.owned(key)?;
        if max_bytes > MAX_PROBE_READ_BYTES {
            return Err(PublicationError::RecordTooLarge);
        }
        self.transport
            .get_bounded(lease, key.as_str(), max_bytes, cancel)
            .await
    }

    /// Conditional creation of an owned probe record (`If-None-Match: *`).
    pub async fn create(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        body: ProbeRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        self.owned(key)?;
        self.transport
            .put_conditional(
                lease,
                key.as_str(),
                Precondition::Create,
                body.0,
                MAX_PROBE_RECORD_BYTES,
                cancel,
            )
            .await
    }

    /// Conditional replacement of an owned probe record (exactly one `If-Match`).
    pub async fn replace(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        expected: &OpaqueEtag,
        body: ProbeRecord,
        cancel: &CancellationToken,
    ) -> Result<PublishOutcome, PublicationError> {
        self.owned(key)?;
        self.transport
            .put_conditional(
                lease,
                key.as_str(),
                Precondition::Replace(expected),
                body.0,
                MAX_PROBE_RECORD_BYTES,
                cancel,
            )
            .await
    }

    /// Deletes exactly the listed keys of this run and returns the count.
    ///
    /// Every key must belong to this run. Deletion is idempotent, so a
    /// cancelled half-run converges by re-running the same recorded list.
    pub async fn delete_owned(
        &self,
        lease: &NativeLease,
        keys: &[ProbeKey],
        cancel: &CancellationToken,
    ) -> Result<u32, PublicationError> {
        let mut deleted = 0u32;
        for key in keys {
            self.owned(key)?;
            self.transport.begin(lease, cancel)?;
            let request = self
                .transport
                .client
                .delete_object()
                .bucket(self.transport.binding.address().bucket_name().as_str())
                .key(key.as_str())
                .send();
            match race_attempt(cancel, async move {
                match request.await {
                    Ok(_) => Ok(()),
                    Err(err) => Err(classify_read_verdict(verdict_of(&err))),
                }
            })
            .await?
            {
                Some(()) => deleted += 1,
                None => return Err(PublicationError::Cancelled),
            }
        }
        Ok(deleted)
    }
}

/// Races one already-built network attempt against cancellation.
///
/// The attempt is polled first, so a completed attempt always wins over a
/// simultaneous cancellation (the true outcome is never discarded). `None`
/// means cancellation won while the attempt was in flight: the request may
/// have been accepted.
async fn race_attempt<T, F>(
    cancel: &CancellationToken,
    attempt: F,
) -> Result<Option<T>, PublicationError>
where
    F: Future<Output = Result<T, PublicationError>>,
{
    tokio::pin!(attempt);
    tokio::select! {
        biased;
        result = &mut attempt => result.map(Some),
        () = cancel.cancelled() => Ok(None),
    }
}

/// What the service actually told us about one attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    /// The request never reached the wire.
    NotSent,
    /// The request may have been sent; no usable answer came back.
    NoVerdict,
    /// A definite service answer with this status.
    Status(u16),
}

fn verdict_of<E>(err: &SdkError<E>) -> Verdict {
    match err {
        SdkError::ConstructionFailure(_) => Verdict::NotSent,
        SdkError::ServiceError(service) => Verdict::Status(service.raw().status().as_u16()),
        // Timeouts, dispatch failures and unparseable responses: the mutation
        // may have been accepted, so there is no verdict.
        _ => Verdict::NoVerdict,
    }
}

/// Classifies one conditional mutation attempt.
///
/// `Ambiguous` covers every dispatched-but-unanswered attempt (including
/// cancellation after dispatch): the caller must search committed ancestry for
/// the persisted operation before deciding on another CAS. Definite answers —
/// absent/403/transport — stay distinct errors, and 3xx answers are contract
/// violations because signed requests never follow redirects.
fn classify_write_verdict(verdict: Verdict) -> Result<PublishOutcome, PublicationError> {
    match verdict {
        Verdict::NotSent => Err(PublicationError::Transport),
        Verdict::NoVerdict => Ok(PublishOutcome::Ambiguous),
        Verdict::Status(412) => Ok(PublishOutcome::PreconditionFailed),
        Verdict::Status(404) => Err(PublicationError::Absent),
        Verdict::Status(401) | Verdict::Status(403) => Err(PublicationError::PermissionDenied),
        Verdict::Status(status) if (300..400).contains(&status) => {
            Err(PublicationError::InvalidResponse)
        }
        Verdict::Status(status) if status >= 500 || status == 429 => {
            Err(PublicationError::Transport)
        }
        Verdict::Status(_) => Err(PublicationError::InvalidResponse),
    }
}

/// The only success claim one conditional put can make: the service answered
/// with a strong entity tag identifying the destination it just wrote. A 200
/// without a strong validator leaves the destination unmatched, so the
/// attempt is `Ambiguous` and never `Committed` — the transport never claims
/// success from an unmatched destination. The caller settles uncertainties
/// against destination evidence ([`OrdinaryObservation`],
/// [`verify_ordinary`]).
fn confirmed_destination(raw_etag: Option<&str>) -> (PublishOutcome, Option<OpaqueEtag>) {
    match raw_etag.and_then(|raw| OpaqueEtag::new(raw.to_owned()).ok()) {
        Some(etag) => (PublishOutcome::Committed, Some(etag)),
        None => (PublishOutcome::Ambiguous, None),
    }
}

/// Classifies one bounded GET attempt; reads never produce `Ambiguous`.
fn classify_read_verdict(verdict: Verdict) -> PublicationError {
    match verdict {
        Verdict::NotSent | Verdict::NoVerdict => PublicationError::Transport,
        Verdict::Status(404) => PublicationError::Absent,
        Verdict::Status(status @ (401 | 403)) => {
            tracing::warn!(
                operation = "s3_read",
                http_status = status,
                "S3 publication credentials were denied"
            );
            PublicationError::PermissionDenied
        }
        Verdict::Status(status) if (300..400).contains(&status) => {
            PublicationError::InvalidResponse
        }
        Verdict::Status(_) => PublicationError::Transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_auth::{AuthorizationAuthority, SecretAccessToken, TokenSource};
    use hfdrive_core::ids::{AccountKey, WorkspaceId};
    use hfdrive_core::storage::{
        BucketBinding, BucketId, BucketName, Namespace, OwnerId, OwnerKind,
    };
    use hfdrive_hf::NativeApi;
    use hfdrive_hf::wire_budget::BudgetConfig;
    use hfdrive_protocol::PublicationProtectionContext;
    use std::future::{Future, pending, ready};
    use std::sync::Arc;
    use zeroize::Zeroizing;

    const ISSUER: &str = "https://huggingface.co";
    const SUBJECT: &str = "subject-fixture";

    fn account() -> AccountKey {
        AccountKey::from_subject(ISSUER, SUBJECT)
    }

    fn workspace_id() -> WorkspaceId {
        WorkspaceId::from_uuid(Uuid::from_bytes([3; 16])).unwrap()
    }

    fn drive_binding() -> DriveBinding {
        DriveBinding {
            account_key: account(),
            bucket: BucketBinding {
                bucket_id: BucketId::new("bucket-stable-1".to_owned()).unwrap(),
                bucket_name: BucketName::new("probe-bucket-1".to_owned()).unwrap(),
                owner_id: OwnerId::new("owner-stable-1".to_owned()).unwrap(),
                owner_kind: OwnerKind::Personal,
                owner_namespace: Namespace::new("alice".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::new(".hfdrive".to_owned()).unwrap(),
            workspace_id: workspace_id(),
        }
    }

    fn context() -> PublicationProtectionContext {
        PublicationProtectionContext {
            connection_id: Uuid::from_bytes([7; 16]),
            account_key: account().to_string(),
            issuer: ISSUER.to_owned(),
            subject: SUBJECT.to_owned(),
            owner_id: "owner-stable-1".to_owned(),
            owner_kind: hfdrive_protocol::OwnerKind::Personal,
            bucket_id: "bucket-stable-1".to_owned(),
            workspace_id: *workspace_id().as_uuid(),
            prefix: ".hfdrive".to_owned(),
        }
    }

    fn record() -> SupplementalCredentialRecord {
        SupplementalCredentialRecord::new(
            context(),
            "AKIAEXAMPLEKEYID1234".to_owned(),
            "secret-key-material-0123456789".to_owned(),
        )
        .unwrap()
    }

    fn budget() -> WireBudget {
        WireBudget::new(BudgetConfig::default())
    }

    struct FixtureTokens {
        authority: AuthorizationAuthority,
    }

    impl TokenSource for FixtureTokens {
        fn access_token(
            &self,
            account: AccountKey,
        ) -> impl Future<Output = Result<Arc<SecretAccessToken>, hfdrive_auth::AuthorizationError>> + Send
        {
            async move {
                Ok(Arc::new(SecretAccessToken::new(
                    Zeroizing::new("fixture-token".to_owned()),
                    account,
                    1,
                    2_000_000_000,
                )))
            }
        }

        fn refresh_after_unauthorized(
            &self,
            account: AccountKey,
            _rejected_generation: u64,
        ) -> impl Future<Output = Result<Arc<SecretAccessToken>, hfdrive_auth::AuthorizationError>> + Send
        {
            self.access_token(account)
        }

        fn authorization_lease(
            &self,
            account: AccountKey,
        ) -> Result<hfdrive_auth::AuthorizationLease, hfdrive_auth::AuthorizationError> {
            let _ = account;
            self.authority.activate()
        }
    }

    fn transport() -> S3Transport {
        S3Transport::bind(
            &drive_binding(),
            &AccountIdentity {
                issuer: ISSUER,
                subject: SUBJECT,
            },
            &record(),
            budget(),
        )
        .unwrap()
    }

    fn lease() -> NativeLease {
        let tokens = Arc::new(FixtureTokens {
            authority: AuthorizationAuthority::new(account(), 1),
        });
        NativeApi::new(tokens, account(), "https://huggingface.co".to_owned())
            .unwrap()
            .capture_lease()
            .unwrap()
    }

    #[tokio::test]
    async fn cancellation_before_dispatch_is_deterministic() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let outcome = transport()
            .create_head(
                &lease(),
                HeadRecord::new(b"{}".as_slice()).unwrap(),
                &cancel,
            )
            .await;
        assert!(
            matches!(outcome, Err(PublicationError::Cancelled)),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn probe_operations_reject_foreign_run_keys() {
        let transport = transport();
        let mine = transport.probe(Uuid::from_bytes([1; 16]));
        let foreign = ProbeKey::new(Uuid::from_bytes([2; 16]), "record").unwrap();
        let lease = lease();
        let cancel = CancellationToken::new();
        let body = ProbeRecord::new(b"x".as_slice()).unwrap();
        assert!(matches!(
            mine.create(&lease, &foreign, body.clone(), &cancel).await,
            Err(PublicationError::KeyOutOfScope)
        ));
        assert!(matches!(
            mine.read(&lease, &foreign, 1024, &cancel).await,
            Err(PublicationError::KeyOutOfScope)
        ));
        assert!(matches!(
            mine.delete_owned(&lease, &[foreign.clone()], &cancel).await,
            Err(PublicationError::KeyOutOfScope)
        ));
    }

    #[test]
    fn probe_keys_reject_traversal_and_nil_runs() {
        assert!(ProbeKey::new(Uuid::from_bytes([1; 16]), "../x").is_err());
        assert!(ProbeKey::new(Uuid::from_bytes([1; 16]), "").is_err());
        assert!(ProbeKey::new(Uuid::nil(), "record").is_err());
        let key = ProbeKey::new(Uuid::from_bytes([1; 16]), "objects/abc").unwrap();
        assert_eq!(
            key.as_str(),
            format!(".hfdrive/probes/{}/objects/abc", Uuid::from_bytes([1; 16]))
        );
    }

    #[test]
    fn probe_key_grammar_rejects_foreign_and_malformed_keys() {
        // A run id with hex letters, so the uppercase spelling really differs.
        let run = Uuid::from_bytes([0xab; 16]);
        let other = Uuid::from_bytes([2; 16]);
        let key = ProbeKey::new(run, "record").unwrap();
        assert_eq!(key.as_str(), format!(".hfdrive/probes/{run}/record"));
        assert_eq!(ProbeKey::owned_name(run, key.as_str()), Some("record"));
        // Foreign runs and malformed shapes are never owned, so journal rows
        // and cleanup cannot target them.
        assert_eq!(
            ProbeKey::owned_name(run, &format!(".hfdrive/probes/{other}/record")),
            None
        );
        assert_eq!(
            ProbeKey::owned_name(run, &format!(".hfdrive/probes/{run}")),
            None
        );
        assert_eq!(
            ProbeKey::owned_name(run, &format!(".hfdrive/probes/{run}/")),
            None
        );
        assert_eq!(
            ProbeKey::owned_name(
                run,
                &format!(".hfdrive/probes/{}/record", run.to_string().to_uppercase())
            ),
            None
        );
        assert_eq!(
            ProbeKey::owned_name(run, &format!(".hfdrive/probes/{run}/../record")),
            None
        );
    }

    #[test]
    fn bind_rejects_account_disagreement() {
        let mut binding = drive_binding();
        binding.account_key = AccountKey::from_subject(ISSUER, "someone-else");
        assert!(matches!(
            S3Transport::bind(
                &binding,
                &AccountIdentity {
                    issuer: ISSUER,
                    subject: SUBJECT
                },
                &record(),
                budget()
            ),
            Err(PublicationError::BindingMismatch)
        ));
    }

    #[test]
    fn bind_rejects_credential_context_disagreement() {
        let mut context = context();
        context.prefix = ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f".to_owned();
        let record =
            SupplementalCredentialRecord::new(context, "key".to_owned(), "secret".to_owned())
                .unwrap();
        assert!(matches!(
            S3Transport::bind(
                &drive_binding(),
                &AccountIdentity {
                    issuer: ISSUER,
                    subject: SUBJECT
                },
                &record,
                budget()
            ),
            Err(PublicationError::BindingMismatch)
        ));
    }

    #[test]
    fn record_bounds_are_enforced_at_construction() {
        assert!(HeadRecord::new(vec![0u8; MAX_HEAD_BYTES]).is_ok());
        assert!(matches!(
            HeadRecord::new(vec![0u8; MAX_HEAD_BYTES + 1]),
            Err(PublicationError::RecordTooLarge)
        ));
        assert!(matches!(
            ProbeRecord::new(vec![0u8; MAX_PROBE_RECORD_BYTES + 1]),
            Err(PublicationError::RecordTooLarge)
        ));
        assert!(ControlRecord::new(vec![0u8; MAX_CONTROL_RECORD_BYTES]).is_ok());
        assert!(matches!(
            ControlRecord::new(vec![0u8; MAX_CONTROL_RECORD_BYTES + 1]),
            Err(PublicationError::RecordTooLarge)
        ));
    }

    #[test]
    fn control_keys_are_the_exact_sync_bookkeeping_grammar_under_hfdrive() {
        let binding = ControlKey::binding();
        assert_eq!(binding.as_str(), ".hfdrive/sync/binding.json");
        assert_eq!(binding.relative().as_str(), ".hfdrive/sync/binding.json");
        assert_eq!(
            ControlKey::owned_name(binding.as_str()),
            Some("sync/binding.json")
        );
        for name in [
            "sync/entries/2fd4e1c6a7b8.json",
            "sync/entries/x.json",
            "sync/entries/2FD4E1C6A7B85E0C2FD4E1C6A7B85E0C2FD4E1C6A7B85E0C2FD4E1C6A7B85E0C.json",
            "sync/entries/2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0.json",
            "sync/entries/2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0cd.json",
            "sync/entries/2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0c2fd4e1c6a7b85e0g.json",
        ] {
            assert!(ControlKey::new(name).is_err(), "must reject {name:?}");
        }
        for name in [
            "",
            "HEAD",
            "sync/entries/",
            "sync/entries/x.txt",
            "sync/entries/a/b.json",
            "sync/entries/.json",
            "sync/other.json",
            "sync/../binding.json",
            "probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/record",
        ] {
            assert!(ControlKey::new(name).is_err(), "must reject {name:?}");
        }
        // The inverse check rejects lookalikes outside the owned namespace.
        for key in [
            "hfdrive/sync/binding.json",
            ".hfdrive/sync/binding.jsonx",
            ".HFDrive/sync/binding.json",
            ".hfdrive2/sync/binding.json",
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/record",
        ] {
            assert_eq!(ControlKey::owned_name(key), None, "must reject {key:?}");
        }
    }

    #[tokio::test]
    async fn control_create_before_dispatch_is_deterministic() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let outcome = transport()
            .create_control(
                &lease(),
                &ControlKey::binding(),
                ControlRecord::new(b"{}".as_slice()).unwrap(),
                &cancel,
            )
            .await;
        assert!(
            matches!(outcome, Err(PublicationError::Cancelled)),
            "{outcome:?}"
        );
    }

    #[test]
    fn metadata_bounds_follow_the_format() {
        let version =
            MetadataRecord::Version(VersionId::from_uuid(Uuid::from_bytes([4; 16])).unwrap());
        let catalog = MetadataRecord::Catalog(Sha256Digest::from_bytes([5; 32]));
        let commit =
            MetadataRecord::Commit(CommitId::from_uuid(Uuid::from_bytes([6; 16])).unwrap());
        assert_eq!(version.max_bytes(), MAX_VERSION_BYTES);
        assert_eq!(catalog.max_bytes(), MAX_CATALOG_BYTES);
        assert_eq!(commit.max_bytes(), MAX_COMMIT_BYTES);
    }

    #[tokio::test]
    async fn race_prefers_a_completed_attempt_even_when_cancelled() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let raced = race_attempt(&cancel, ready(Ok(PublishOutcome::Committed))).await;
        assert_eq!(raced.unwrap(), Some(PublishOutcome::Committed));
    }

    #[tokio::test]
    async fn race_reports_in_flight_cancellation() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let raced: Option<PublishOutcome> = race_attempt(&cancel, pending()).await.unwrap();
        assert_eq!(raced, None);
    }

    #[tokio::test]
    async fn race_returns_the_attempt_without_cancellation() {
        let cancel = CancellationToken::new();
        let raced = race_attempt(&cancel, ready(Ok(PublishOutcome::PreconditionFailed))).await;
        assert_eq!(raced.unwrap(), Some(PublishOutcome::PreconditionFailed));
    }

    #[test]
    fn write_verdict_classifies_conditional_answers() {
        assert!(matches!(
            classify_write_verdict(Verdict::Status(412)),
            Ok(PublishOutcome::PreconditionFailed)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(404)),
            Err(PublicationError::Absent)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(403)),
            Err(PublicationError::PermissionDenied)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(401)),
            Err(PublicationError::PermissionDenied)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(301)),
            Err(PublicationError::InvalidResponse)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(307)),
            Err(PublicationError::InvalidResponse)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(500)),
            Err(PublicationError::Transport)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(503)),
            Err(PublicationError::Transport)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(429)),
            Err(PublicationError::Transport)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::Status(400)),
            Err(PublicationError::InvalidResponse)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::NoVerdict),
            Ok(PublishOutcome::Ambiguous)
        ));
        assert!(matches!(
            classify_write_verdict(Verdict::NotSent),
            Err(PublicationError::Transport)
        ));
    }

    #[test]
    fn read_verdict_never_reports_ambiguity() {
        assert!(matches!(
            classify_read_verdict(Verdict::Status(404)),
            PublicationError::Absent
        ));
        assert!(matches!(
            classify_read_verdict(Verdict::Status(403)),
            PublicationError::PermissionDenied
        ));
        assert!(matches!(
            classify_read_verdict(Verdict::Status(302)),
            PublicationError::InvalidResponse
        ));
        assert!(matches!(
            classify_read_verdict(Verdict::Status(500)),
            PublicationError::Transport
        ));
        assert!(matches!(
            classify_read_verdict(Verdict::NoVerdict),
            PublicationError::Transport
        ));
        assert!(matches!(
            classify_read_verdict(Verdict::NotSent),
            PublicationError::Transport
        ));
    }

    #[test]
    fn sdk_failures_decompose_into_verdicts() {
        assert_eq!(
            verdict_of(&SdkError::<()>::construction_failure("bad")),
            Verdict::NotSent
        );
        assert_eq!(
            verdict_of(&SdkError::<()>::timeout_error("slow")),
            Verdict::NoVerdict
        );
    }

    // ---- ordinary user objects ----

    fn ordinary_key(name: &str) -> OrdinaryPath {
        OrdinaryPath::new(name.to_owned()).unwrap()
    }

    fn strong_etag(raw: &str) -> OpaqueEtag {
        OpaqueEtag::new(raw.to_owned()).unwrap()
    }

    fn snapshot(path: &std::path::Path, size: u64) -> StableSnapshot {
        StableSnapshot {
            snapshot_id: hfdrive_core::ids::SnapshotId::new(),
            upload_id: hfdrive_core::ids::UploadId::new(),
            path: path.to_owned(),
            size,
            sha256: Sha256Digest::of(b"fixture"),
        }
    }

    #[test]
    fn ordinary_source_checksum_binds_the_snapshot_and_rejects_length_drift() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snapshot.bin");
        std::fs::write(&path, b"fixture").unwrap();
        let source = snapshot(&path, 7);
        assert_eq!(
            S3Transport::ordinary_source_checksum(&source).unwrap(),
            "8W0F7GspJI0sYa2x6SY/eOT3us4blVAUotF4cs/kBk0="
        );
        std::fs::write(&path, b"fixture!").unwrap();
        assert!(matches!(
            S3Transport::ordinary_source_checksum(&source),
            Err(PublicationError::SourceChanged)
        ));
    }

    #[test]
    fn ordinary_observation_rejects_missing_weak_and_unbounded_answers() {
        let key = ordinary_key("photos/50% off #1 caf\u{e9}.jpg");
        let observed =
            OrdinaryObservation::from_head(key.clone(), Some(0), Some("\"tag-1\"".to_owned()))
                .unwrap();
        assert_eq!(observed.key(), &key);
        assert_eq!(
            observed.size(),
            0,
            "zero bytes are a first-class observation"
        );
        assert_eq!(observed.etag(), &strong_etag("\"tag-1\""));
        // Missing, weak, unquoted and malformed validators are never accepted.
        for raw in [
            None,
            Some("W/\"weak\"".to_owned()),
            Some("unquoted".to_owned()),
            Some("\"a\", \"b\"".to_owned()),
        ] {
            assert!(
                OrdinaryObservation::from_head(key.clone(), Some(3), raw).is_err(),
                "must reject the observation"
            );
        }
        // A missing or negative size is never invented.
        for length in [None, Some(-1)] {
            assert!(
                OrdinaryObservation::from_head(key.clone(), length, Some("\"tag-1\"".to_owned()))
                    .is_err()
            );
        }
    }

    #[test]
    fn ordinary_writes_never_claim_success_from_an_unmatched_destination() {
        let key = ordinary_key("photos/cat.jpg");
        let evidence = Some(OrdinaryObservation::from_parts(
            key.clone(),
            4,
            strong_etag("\"tag-1\""),
        ));
        let committed = OrdinaryWrite::from_answer(PublishOutcome::Committed, evidence.clone());
        assert_eq!(committed.outcome(), PublishOutcome::Committed);
        assert_eq!(committed.evidence(), evidence.as_ref());
        // A confirmed answer without destination evidence is never success.
        let unmatched = OrdinaryWrite::from_answer(PublishOutcome::Committed, None);
        assert_eq!(unmatched.outcome(), PublishOutcome::Ambiguous);
        assert!(unmatched.evidence().is_none());
        // Refusals and uncertainties carry no evidence either.
        for outcome in [
            PublishOutcome::PreconditionFailed,
            PublishOutcome::Ambiguous,
        ] {
            let write = OrdinaryWrite::from_answer(outcome, evidence.clone());
            assert_eq!(write.outcome(), outcome);
            assert!(write.evidence().is_none());
        }
    }

    #[test]
    fn streamed_chunks_are_bounded_and_zero_copy() {
        let mut splitter = ChunkSplitter::new(2);
        splitter.feed(Bytes::from_static(b"abcde"));
        assert_eq!(splitter.next_piece().unwrap().as_ref(), b"ab");
        assert_eq!(splitter.next_piece().unwrap().as_ref(), b"cd");
        assert_eq!(splitter.next_piece().unwrap().as_ref(), b"e");
        assert!(splitter.next_piece().is_none());

        // Empty wire chunks carry nothing; a chunk within the bound is untouched.
        let mut splitter = ChunkSplitter::new(8);
        splitter.feed(Bytes::new());
        assert!(splitter.next_piece().is_none());
        splitter.feed(Bytes::from_static(b"abc"));
        assert_eq!(splitter.next_piece().unwrap().as_ref(), b"abc");
    }

    #[test]
    fn entry_keys_pin_the_exact_path_hash_derivation() {
        // Golden: sha256("a") pins the derivation and its hex spelling.
        let pinned = ControlKey::path_entry(&ordinary_key("a"));
        assert_eq!(
            pinned.as_str(),
            ".hfdrive/sync/entries/ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb.json"
        );
        assert_eq!(
            ControlKey::owned_name(pinned.as_str()),
            Some(
                "sync/entries/ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb.json"
            )
        );
        // Literal special characters address their own records exactly.
        let special = ordinary_key("photos/50% off #1 caf\u{e9}.jpg");
        assert_eq!(
            ControlKey::path_entry(&special),
            ControlKey::entry(&Sha256Digest::of(special.as_str().as_bytes()))
        );
        // Distinct literal spellings never share an entry record.
        assert_ne!(
            ControlKey::path_entry(&ordinary_key("photos/caf\u{e9}.jpg")),
            ControlKey::path_entry(&ordinary_key("photos/cafe\u{301}.jpg"))
        );
    }

    #[tokio::test]
    async fn control_replace_is_per_path_cas_only() {
        let transport = transport();
        let lease = lease();
        let cancel = CancellationToken::new();
        let body = ControlRecord::new(b"{}".as_slice()).unwrap();
        let etag = strong_etag("\"tag-1\"");
        // The setup binding is final: it is never replaced, even under If-Match.
        assert!(matches!(
            transport
                .replace_control(&lease, &ControlKey::binding(), &etag, body.clone(), &cancel)
                .await,
            Err(PublicationError::KeyOutOfScope)
        ));
        // Per-path entries are CAS targets; a cancelled dispatch is deterministic.
        let entry = ControlKey::path_entry(&ordinary_key("photos/cat.jpg"));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            transport
                .replace_control(&lease, &entry, &etag, body, &cancelled)
                .await,
            Err(PublicationError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn ordinary_writes_before_dispatch_are_deterministic() {
        let transport = transport();
        let lease = lease();
        let key = ordinary_key("photos/cat.jpg");
        let source = snapshot(std::path::Path::new("unused-capture.bin"), 0);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            transport
                .create_ordinary(&lease, &key, &source, &cancelled)
                .await,
            Err(PublicationError::Cancelled)
        ));
        assert!(matches!(
            transport
                .replace_ordinary(&lease, &key, &source, &strong_etag("\"tag-1\""), &cancelled)
                .await,
            Err(PublicationError::Cancelled)
        ));
    }

    #[test]
    fn confirmed_destination_requires_a_strong_validator() {
        assert_eq!(
            confirmed_destination(Some("\"tag-1\"")),
            (PublishOutcome::Committed, Some(strong_etag("\"tag-1\"")))
        );
        for raw in [None, Some("W/\"weak\""), Some("unquoted")] {
            let (outcome, etag) = confirmed_destination(raw);
            assert_eq!(outcome, PublishOutcome::Ambiguous, "must not claim success");
            assert!(etag.is_none());
        }
    }
}
