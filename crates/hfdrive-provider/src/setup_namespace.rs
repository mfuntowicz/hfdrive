//! Read-only observation of one bucket root and the reviewed-enable
//! classification derived from it.
//!
//! Everything here observes and classifies; nothing mutates the bucket. A
//! complete paginated inventory plus two bounded control reads decide whether
//! the bucket is enabled (the reserved namespace does not exist yet), resumes
//! an interrupted enable (a valid binding record without a `HEAD`), connects an
//! existing committed workspace (a valid `HEAD`), or must be rejected. A root
//! file named `.hfdrive`, a Windows case-equivalent root spelling, foreign
//! control data and incompatible records are surfaced by exact path and are
//! never deleted, overwritten or hidden; ordinary root keys — `HEAD`,
//! `objects/`, `.hfdrive-notes`, a nested `team/.hfdrive/` — are user data.
//!
//! The durable binding record `.hfdrive/sync/binding.json` is a small bounded
//! versioned document scoped to the stable bucket, workspace and root
//! identities plus the persisted bootstrap ids. It is read here through the
//! native path (no S3 credentials) and created exactly once with
//! `If-None-Match: *` by the transport; it is never replaced — a racing winner
//! is joined after a fresh review. The bootstrap ids are persisted in the
//! preview before any remote effect and re-used verbatim by every resumed
//! bootstrap so a re-drive reproduces byte-identical immutable records.

use hfdrive_core::format::{self, HeadV1};
use hfdrive_core::ids::{CommitId, DeviceId, GenerationId, ItemId, OperationId, VersionId};
use hfdrive_core::storage::{
    BucketId, BucketName, DriveBinding, ImmutableKey, Namespace, OwnerId, PayloadKey, RemotePrefix,
    Sha256Digest,
};
use hfdrive_hf::{
    HeadFormat, HeadRead, NativeBucketStore, NativeControl, NativeLease, PageCursor, PathKind,
};
use hfdrive_protocol as wire;
use hfdrive_publication::ProbeKey;
use hfdrive_publication::transport::{ControlKey, MAX_CONTROL_RECORD_BYTES};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{operations::error, storage::native_failure};

/// The one reserved root component of the bucket namespace. Only this exact
/// spelling (and Windows case-equivalent spellings, which cannot coexist with
/// it) is reserved; every other root name is an ordinary user path.
pub(crate) const RESERVED_ROOT: &str = ".hfdrive";

/// The exact owned key of the durable workspace binding record.
pub(crate) const BINDING_KEY: &str = ".hfdrive/sync/binding.json";
/// The managed `HEAD` key of the workspace.
pub(crate) const HEAD_KEY: &str = ".hfdrive/HEAD";

/// The versioned binding document schema.
pub(crate) const BINDING_SCHEMA: &str = "hfdrive-binding-v1";
/// Bound for one versioned binding document.
pub(crate) const MAX_BINDING_BYTES: usize = MAX_CONTROL_RECORD_BYTES;

/// Complete inventories are paginated to exhaustion within these bounds; a
/// larger bucket is never fingerprinted as if its listing were complete.
pub(crate) const MAX_INVENTORY_ENTRIES: usize = 1_000_000;
/// Page bound of one complete inventory walk.
pub(crate) const MAX_INVENTORY_PAGES: usize = 4096;

// ---------------------------------------------------------------------------
// Complete bucket inventory (read-only)
// ---------------------------------------------------------------------------

/// One entry of the complete bucket inventory listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InventoryEntry {
    /// Exact bucket-relative key, verbatim.
    pub key: String,
    /// File entries versus directory markers.
    pub is_file: bool,
    /// Observed object size.
    pub size: u64,
    /// Native content identity (Xet id) when the service reports one, else `""`.
    pub content_id: String,
    /// The listing's observation stamp (modification/upload markers) — the
    /// only change evidence for entries with no content identity.
    pub stamp: String,
}

/// Where one observed key lives relative to the reserved namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RootPlacement {
    /// An ordinary user path; `.hfdrive` reserves only its exact first component.
    Ordinary,
    /// A key of the reserved namespace, including its root marker.
    Control,
    /// A root path that cannot coexist with the reserved namespace on Windows.
    ReservedConflict,
}

/// Classifies one complete-inventory key by its exact spelling. Nothing is
/// normalized: `photos/cat.jpg`, `HEAD`, `.hfdrive-notes` and
/// `team/.hfdrive/readme` are ordinary; only the first path component decides
/// reservation.
pub(crate) fn root_placement(key: &str, is_file: bool) -> RootPlacement {
    if key == RESERVED_ROOT {
        // A root file named `.hfdrive` blocks the namespace it would create;
        // a directory marker entry is the namespace root itself.
        return if is_file {
            RootPlacement::ReservedConflict
        } else {
            RootPlacement::Control
        };
    }
    let first = key.split('/').next().unwrap_or("");
    if first == RESERVED_ROOT {
        return RootPlacement::Control;
    }
    if hfdrive_windows::filesystem::windows_case_equivalent(first, RESERVED_ROOT) {
        return RootPlacement::ReservedConflict;
    }
    RootPlacement::Ordinary
}

/// Whether one reserved-namespace key is known managed bookkeeping.
///
/// Known: the namespace root marker, `HEAD`, `sync/binding.json`,
/// `sync/entries/<path-hash>.json` (using the shared 64-character lowercase
/// hex grammar), `probes/<run-id>/<name>`, and the immutable record namespaces
/// `objects/`, `versions/`, `catalog/`, `commits/`. Anything else inside
/// `.hfdrive/` is foreign data and blocks setup.
pub(crate) fn control_key_known(key: &str, is_file: bool) -> bool {
    if key == RESERVED_ROOT {
        return !is_file;
    }
    let Some(suffix) = key.strip_prefix(&format!("{RESERVED_ROOT}/")) else {
        return false;
    };
    if !is_file {
        if matches!(
            suffix,
            "sync" | "sync/entries" | "probes" | "objects" | "versions" | "catalog" | "commits"
        ) {
            return true;
        }
        if let Some(rest) = suffix.strip_prefix("probes/") {
            return probe_directory_shape(rest);
        }
        return false;
    }
    if suffix == "HEAD" || suffix == "sync/binding.json" {
        return true;
    }
    if suffix.starts_with("sync/entries/") {
        return ControlKey::owned_name(key).is_some();
    }
    if let Some(rest) = suffix.strip_prefix("probes/") {
        return probe_fixture_shape(rest);
    }
    if let Some(immutable) = canonical_immutable_key(suffix) {
        return RemotePrefix::workspace().immutable_key(immutable).as_str() == key;
    }
    false
}

/// Parses the actual immutable key grammar, rather than accepting arbitrary
/// filenames below a managed directory. Re-formatting through the canonical
/// prefix also rejects alternate spellings instead of normalizing them.
fn canonical_immutable_key(suffix: &str) -> Option<ImmutableKey> {
    if suffix.starts_with("objects/") {
        return suffix
            .parse::<PayloadKey>()
            .ok()
            .map(PayloadKey::immutable_key);
    }
    if let Some(name) = suffix.strip_prefix("versions/") {
        return name
            .strip_suffix(".json")?
            .parse::<VersionId>()
            .ok()
            .map(ImmutableKey::Version);
    }
    if let Some(name) = suffix.strip_prefix("catalog/") {
        return name
            .strip_suffix(".json")?
            .parse::<Sha256Digest>()
            .ok()
            .map(ImmutableKey::Catalog);
    }
    if let Some(name) = suffix.strip_prefix("commits/") {
        return name
            .strip_suffix(".json")?
            .parse::<CommitId>()
            .ok()
            .map(ImmutableKey::Commit);
    }
    None
}

fn probe_directory_shape(rest: &str) -> bool {
    let (run, child) = rest.split_once('/').unwrap_or((rest, ""));
    let Ok(run_id) = Uuid::parse_str(run) else {
        return false;
    };
    RemotePrefix::probe(run_id).is_ok()
        && matches!(
            child,
            "" | "objects" | "versions" | "catalog" | "commits" | "records"
        )
}

/// `.hfdrive/probes/<run-id>/<name>`: a canonical non-nil lowercase run id and
/// one owned probe key name — the same grammar the probe journal writes.
fn probe_fixture_shape(rest: &str) -> bool {
    let Some((run, name)) = rest.split_once('/') else {
        return false;
    };
    let Ok(run_id) = Uuid::parse_str(run) else {
        return false;
    };
    run_id.hyphenated().to_string() == run && ProbeKey::new(run_id, name).is_ok()
}

/// Every entry of the complete inventory whose path is ordinary user data.
pub(crate) fn ordinary_entries(entries: &[InventoryEntry]) -> Vec<&InventoryEntry> {
    entries
        .iter()
        .filter(|entry| root_placement(&entry.key, entry.is_file) == RootPlacement::Ordinary)
        .collect()
}

/// Count of ordinary bucket files at their literal bucket paths.
pub(crate) fn ordinary_file_count(entries: &[InventoryEntry]) -> u64 {
    ordinary_entries(entries)
        .into_iter()
        .filter(|entry| entry.is_file)
        .count() as u64
}

/// Exact root spellings that cannot coexist with the reserved namespace.
pub(crate) fn reserved_conflicts(entries: &[InventoryEntry]) -> Vec<String> {
    let mut paths: Vec<String> = entries
        .iter()
        .filter(|entry| {
            root_placement(&entry.key, entry.is_file) == RootPlacement::ReservedConflict
        })
        .map(|entry| entry.key.clone())
        .collect();
    paths.sort();
    paths
}

/// Entries whose observed content has no native identity: nothing proves their
/// bytes, so they are never folded into a proven-stable set. Sorted exact keys.
pub(crate) fn unverified_content(entries: &[InventoryEntry]) -> Vec<String> {
    let mut keys: Vec<String> = ordinary_entries(entries)
        .into_iter()
        .filter(|entry| entry.is_file && entry.content_id.is_empty())
        .map(|entry| entry.key.clone())
        .collect();
    keys.sort();
    keys
}

/// Deterministic fingerprint of the complete ordinary inventory: every
/// ordinary entry hashed in key order. Entries with a content identity are
/// proven stable through it; entries without one contribute their observation
/// stamp and an explicit unproven marker, so a same-size edit never
/// fingerprints as unchanged and such bytes are never claimed stable.
/// Control-namespace keys are deliberately excluded — probe fixtures and
/// setup bookkeeping are dispatch artifacts, and the binding record is
/// compared as reviewed identity instead — so a resumed bootstrap never looks
/// like a changed namespace. `connect` recomputes it and requires equality.
pub(crate) fn ordinary_fingerprint(entries: &[InventoryEntry]) -> Sha256Digest {
    let mut sorted = ordinary_entries(entries);
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    let mut hasher = Sha256::new();
    for entry in sorted {
        hasher.update(entry.key.as_bytes());
        hasher.update([0]);
        hasher.update([if entry.is_file { b'f' } else { b'd' }]);
        hasher.update([0]);
        hasher.update(entry.size.to_string().as_bytes());
        hasher.update([0]);
        if entry.content_id.is_empty() {
            hasher.update(b"unproven");
            hasher.update([0]);
            hasher.update(entry.stamp.as_bytes());
            hasher.update([0]);
        } else {
            hasher.update(entry.content_id.as_bytes());
            hasher.update([0]);
        }
    }
    hasher.update([if reserved_conflicts(entries).is_empty() {
        b'c'
    } else {
        b'C'
    }]);
    Sha256Digest::from_bytes(hasher.finalize().into())
}

/// Walks the complete bucket inventory page by page (read-only). The listing
/// is only returned when it is provably complete within the bounds.
pub(crate) async fn read_bucket_inventory<T: hfdrive_auth::TokenSource>(
    control: &NativeControl<T>,
    lease: &NativeLease,
    bucket: &hfdrive_core::storage::BucketBinding,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<Vec<InventoryEntry>, wire::ProtocolError> {
    let mut entries: Vec<InventoryEntry> = Vec::new();
    let mut cursor: Option<PageCursor> = None;
    for _ in 0..MAX_INVENTORY_PAGES {
        if cancel.is_cancelled() {
            return Err(error(
                wire::ProtocolErrorCode::Cancelled,
                "The preview was cancelled",
            ));
        }
        let page = control
            .list_tree_page(lease, bucket, None, true, 1000, cursor, cancel)
            .await
            .map_err(native_failure)?;
        for entry in page.entries {
            entries.push(InventoryEntry {
                key: entry.key,
                is_file: entry.kind == PathKind::File,
                size: entry.size,
                content_id: entry
                    .xet_file_id
                    .map(|id| id.as_str().to_owned())
                    .unwrap_or_default(),
                stamp: format!(
                    "{}|{}|{}",
                    entry.mtime.as_deref().unwrap_or(""),
                    entry.mtime_nanos.unwrap_or(0),
                    entry.uploaded_at.as_deref().unwrap_or("")
                ),
            });
        }
        if entries.len() > MAX_INVENTORY_ENTRIES {
            return Err(native_failure(hfdrive_hf::NativeError::TooManyEntries));
        }
        cursor = page.next;
        if cursor.is_none() {
            return Ok(entries);
        }
    }
    Err(native_failure(hfdrive_hf::NativeError::TooManyEntries))
}

// ---------------------------------------------------------------------------
// Bounded control reads (read-only)
// ---------------------------------------------------------------------------

/// The observed managed `HEAD`, classified before any decision is made. An
/// oversized or undecodable `HEAD` is never reported as an empty workspace.
#[derive(Clone, Debug)]
pub(crate) enum HeadState {
    Missing,
    TooLarge { size: u64 },
    Invalid(String),
    Record(HeadV1),
}

/// The observed durable binding record.
#[derive(Clone, Debug)]
pub(crate) enum BindingState {
    Absent,
    Record(Box<WorkspaceBindingRecord>),
    Invalid(String),
}

/// One bounded native read of `.hfdrive/HEAD` (no S3 credentials).
pub(crate) async fn read_head_state<T: hfdrive_auth::TokenSource>(
    control: &NativeControl<T>,
    lease: &NativeLease,
    bucket: &hfdrive_core::storage::BucketBinding,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<HeadState, wire::ProtocolError> {
    match control
        .read_head_record(lease, bucket, &RemotePrefix::workspace(), cancel)
        .await
        .map_err(native_failure)?
    {
        HeadRead::Missing => Ok(HeadState::Missing),
        HeadRead::TooLarge { size } => Ok(HeadState::TooLarge { size }),
        HeadRead::Record(record) => {
            if !matches!(record.format, HeadFormat::V1 { .. }) {
                return Ok(HeadState::Invalid(
                    "the managed HEAD uses an unsupported format".to_owned(),
                ));
            }
            match format::from_head_bytes(&record.bytes) {
                Ok(head) => Ok(HeadState::Record(head)),
                Err(_) => Ok(HeadState::Invalid("the managed HEAD is invalid".to_owned())),
            }
        }
    }
}

/// One bounded native read of `.hfdrive/sync/binding.json` (no S3 credentials).
pub(crate) async fn read_binding_state<T: hfdrive_auth::TokenSource>(
    native: &NativeBucketStore<T>,
    lease: &NativeLease,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<BindingState, wire::ProtocolError> {
    let key = ControlKey::binding();
    let bytes = native
        .read_record(lease, key.relative(), MAX_BINDING_BYTES, cancel)
        .await
        .map_err(native_failure)?;
    match bytes {
        None => Ok(BindingState::Absent),
        Some(bytes) => match WorkspaceBindingRecord::decode(&bytes) {
            Ok(record) => Ok(BindingState::Record(Box::new(record))),
            Err(failure) => Ok(BindingState::Invalid(failure.to_string())),
        },
    }
}

// ---------------------------------------------------------------------------
// Workspace binding record
// ---------------------------------------------------------------------------

/// The exact durable identities one enable persists before any remote effect.
/// A resumed bootstrap re-drives byte-identical immutable records under these
/// ids and never invents a fresh identity.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BootstrapIds {
    pub operation_id: Uuid,
    pub commit_id: Uuid,
    pub generation_id: Uuid,
    pub probe_run_id: Uuid,
    /// The device that authored the initial immutable commit. Existing
    /// five-member bindings decode with `None`; every new enable persists it.
    pub author_device_id: Option<Uuid>,
    /// The initial commit's exact creation timestamp. Persisted so a resumed
    /// bootstrap reproduces the very same commit record bytes.
    pub created_at: String,
}

impl BootstrapIds {
    /// Fresh identities for one new enable on this device. Only ever called
    /// when no prior preview or binding record fixed any.
    pub fn fresh_for_device(device_id: DeviceId) -> Self {
        Self {
            operation_id: *OperationId::new().as_uuid(),
            commit_id: *CommitId::new().as_uuid(),
            generation_id: *GenerationId::new().as_uuid(),
            probe_run_id: *GenerationId::new().as_uuid(),
            author_device_id: Some(*device_id.as_uuid()),
            created_at: crate::sync::outbox::display_timestamp(now_100ns()),
        }
    }

    /// Legacy/test identities without author evidence. New production enables
    /// use [`Self::fresh_for_device`].
    #[cfg(test)]
    pub fn fresh() -> Self {
        let mut ids = Self::fresh_for_device(DeviceId::new());
        ids.author_device_id = None;
        ids
    }

    /// Structural validation: every id is a non-nil identifier and the
    /// timestamp is the canonical RFC 3339 UTC spelling the core format
    /// requires, so a foreign binding can never reach initialization with an
    /// invalid commit timestamp.
    pub fn validate(&self) -> Result<(), BindingRecordError> {
        for id in [
            self.operation_id,
            self.commit_id,
            self.generation_id,
            self.probe_run_id,
        ] {
            if id.is_nil() {
                return Err(BindingRecordError::Identity(
                    "a bootstrap identifier is nil",
                ));
            }
        }
        if self.author_device_id.is_some_and(|id| id.is_nil()) {
            return Err(BindingRecordError::Identity(
                "the bootstrap author device identifier is nil",
            ));
        }
        if !format::is_canonical_timestamp(&self.created_at) {
            return Err(BindingRecordError::Identity(
                "the bootstrap timestamp is not a canonical RFC 3339 UTC timestamp",
            ));
        }
        Ok(())
    }

    /// Canonical member value for the binding document: the one accepted
    /// spelling of every field.
    fn value(&self) -> Result<format::Value, BindingRecordError> {
        self.validate()?;
        let mut members = Vec::with_capacity(6);
        if let Some(author) = self.author_device_id {
            members.push((
                "author_device_id".to_owned(),
                format::Value::Str(canonical_uuid(author)?),
            ));
        }
        members.extend([
            (
                "commit_id".to_owned(),
                format::Value::Str(canonical_uuid(self.commit_id)?),
            ),
            (
                "created_at".to_owned(),
                format::Value::Str(self.created_at.clone()),
            ),
            (
                "generation_id".to_owned(),
                format::Value::Str(canonical_uuid(self.generation_id)?),
            ),
            (
                "operation_id".to_owned(),
                format::Value::Str(canonical_uuid(self.operation_id)?),
            ),
            (
                "probe_run_id".to_owned(),
                format::Value::Str(canonical_uuid(self.probe_run_id)?),
            ),
        ]);
        Ok(format::Value::Object(members))
    }

    fn from_value(value: &format::Value) -> Result<Self, BindingRecordError> {
        let format::Value::Object(members) = value else {
            return Err(BindingRecordError::Malformed(
                "the bootstrap block is not an object",
            ));
        };
        if !matches!(members.len(), 5 | 6) {
            return Err(BindingRecordError::Malformed(
                "the bootstrap block has missing or unknown members",
            ));
        }
        let author_device_id = (members.len() == 6)
            .then(|| take_uuid(members, "author_device_id"))
            .transpose()?;
        let ids = Self {
            operation_id: take_uuid(members, "operation_id")?,
            commit_id: take_uuid(members, "commit_id")?,
            generation_id: take_uuid(members, "generation_id")?,
            probe_run_id: take_uuid(members, "probe_run_id")?,
            author_device_id,
            created_at: take_str(members, "created_at")?,
        };
        ids.validate()?;
        Ok(ids)
    }

    pub fn operation(&self) -> Result<OperationId, BindingRecordError> {
        self.validate()?;
        OperationId::from_uuid(self.operation_id)
            .map_err(|_| BindingRecordError::Identity("invalid operation id"))
    }

    pub fn commit(&self) -> Result<CommitId, BindingRecordError> {
        self.validate()?;
        CommitId::from_uuid(self.commit_id)
            .map_err(|_| BindingRecordError::Identity("invalid commit id"))
    }

    pub fn generation(&self) -> Result<GenerationId, BindingRecordError> {
        self.validate()?;
        GenerationId::from_uuid(self.generation_id)
            .map_err(|_| BindingRecordError::Identity("invalid generation id"))
    }

    pub fn probe_run(&self) -> Result<GenerationId, BindingRecordError> {
        self.validate()?;
        GenerationId::from_uuid(self.probe_run_id)
            .map_err(|_| BindingRecordError::Identity("invalid probe run id"))
    }

    pub fn author_device(&self) -> Result<Option<DeviceId>, BindingRecordError> {
        self.validate()?;
        self.author_device_id
            .map(DeviceId::from_uuid)
            .transpose()
            .map_err(|_| BindingRecordError::Identity("invalid author device id"))
    }
}

/// Why one binding document is not a valid record.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum BindingRecordError {
    #[error("the binding record exceeds its size bound")]
    TooLarge,
    #[error("the binding record is not a valid versioned document: {0}")]
    Malformed(&'static str),
    #[error("the binding record names schema {0:?}; this build only reads {BINDING_SCHEMA}")]
    Schema(String),
    #[error("the binding record has an invalid identity: {0}")]
    Identity(&'static str),
}

/// The one bounded versioned binding document at `.hfdrive/sync/binding.json`.
///
/// It is scoped to the stable owner, bucket, workspace and root identities and
/// carries the persisted bootstrap ids. Created exactly once with
/// `If-None-Match: *`; a racing winner is joined after a fresh review and the
/// record is never replaced. Its bytes use the core canonical record codec:
/// one spelling per value, sorted members, no whitespace — any other spelling
/// is rejected, never normalized.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkspaceBindingRecord {
    pub schema: String,
    pub owner_id: String,
    pub owner_kind: wire::OwnerKind,
    pub owner_namespace: String,
    pub bucket_id: String,
    pub bucket_name: String,
    pub workspace_id: Uuid,
    pub root_item_id: Uuid,
    pub bootstrap: BootstrapIds,
}

impl WorkspaceBindingRecord {
    /// Builds the exact record for one reviewed binding, root identity and
    /// persisted bootstrap.
    pub fn new(binding: &DriveBinding, root_item_id: ItemId, bootstrap: &BootstrapIds) -> Self {
        Self {
            schema: BINDING_SCHEMA.to_owned(),
            owner_id: binding.bucket.owner_id.as_str().to_owned(),
            owner_kind: match binding.bucket.owner_kind {
                hfdrive_core::storage::OwnerKind::Personal => wire::OwnerKind::Personal,
                hfdrive_core::storage::OwnerKind::Organization => wire::OwnerKind::Organization,
            },
            owner_namespace: binding.bucket.owner_namespace.as_str().to_owned(),
            bucket_id: binding.bucket.bucket_id.as_str().to_owned(),
            bucket_name: binding.bucket.bucket_name.as_str().to_owned(),
            workspace_id: *binding.workspace_id.as_uuid(),
            root_item_id: *root_item_id.as_uuid(),
            bootstrap: bootstrap.clone(),
        }
    }

    /// Whether this record documents exactly the selected owner, bucket and
    /// workspace. The root identity and bootstrap are adopted from the record,
    /// never silently reassigned.
    pub fn covers(&self, binding: &DriveBinding) -> bool {
        self.schema == BINDING_SCHEMA
            && self.owner_id == binding.bucket.owner_id.as_str()
            && self.owner_namespace == binding.bucket.owner_namespace.as_str()
            && self.bucket_id == binding.bucket.bucket_id.as_str()
            && self.bucket_name == binding.bucket.bucket_name.as_str()
            && self.workspace_id == *binding.workspace_id.as_uuid()
            && self.owner_kind
                == match binding.bucket.owner_kind {
                    hfdrive_core::storage::OwnerKind::Personal => wire::OwnerKind::Personal,
                    hfdrive_core::storage::OwnerKind::Organization => wire::OwnerKind::Organization,
                }
    }

    /// Canonical document members in the one accepted spelling.
    fn members(&self) -> Result<Vec<(String, format::Value)>, BindingRecordError> {
        self.validate()?;
        Ok(vec![
            ("bootstrap".to_owned(), self.bootstrap.value()?),
            (
                "bucket_id".to_owned(),
                format::Value::Str(self.bucket_id.clone()),
            ),
            (
                "bucket_name".to_owned(),
                format::Value::Str(self.bucket_name.clone()),
            ),
            (
                "owner_id".to_owned(),
                format::Value::Str(self.owner_id.clone()),
            ),
            (
                "owner_kind".to_owned(),
                format::Value::Str(owner_kind_text(self.owner_kind).to_owned()),
            ),
            (
                "owner_namespace".to_owned(),
                format::Value::Str(self.owner_namespace.clone()),
            ),
            (
                "root_item_id".to_owned(),
                format::Value::Str(canonical_uuid(self.root_item_id)?),
            ),
            ("schema".to_owned(), format::Value::Str(self.schema.clone())),
            (
                "workspace_id".to_owned(),
                format::Value::Str(canonical_uuid(self.workspace_id)?),
            ),
        ])
    }

    /// Canonical document bytes, bounded at [`MAX_BINDING_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, BindingRecordError> {
        let bytes = format::encode_object(&self.members()?).map_err(|_| {
            BindingRecordError::Malformed("the binding record does not encode canonically")
        })?;
        if bytes.len() > MAX_BINDING_BYTES {
            return Err(BindingRecordError::TooLarge);
        }
        Ok(bytes)
    }

    /// Decodes and fully validates one observed document. Whitespace,
    /// reordered or duplicate members, non-minimal escapes and every other
    /// noncanonical spelling are rejected by the core canonical codec before
    /// any field is read — never normalized.
    pub fn decode(bytes: &[u8]) -> Result<Self, BindingRecordError> {
        if bytes.len() > MAX_BINDING_BYTES {
            return Err(BindingRecordError::TooLarge);
        }
        let value = format::decode_value(bytes)
            .map_err(|_| BindingRecordError::Malformed("not canonical record JSON"))?;
        let record = Self::from_value(&value)?;
        record.validate()?;
        Ok(record)
    }

    /// Exact member extraction: every expected member present exactly once and
    /// nothing else — a document with unknown or missing members is not this
    /// record.
    fn from_value(value: &format::Value) -> Result<Self, BindingRecordError> {
        let format::Value::Object(members) = value else {
            return Err(BindingRecordError::Malformed(
                "the binding record is not an object",
            ));
        };
        if members.len() != 9 {
            return Err(BindingRecordError::Malformed(
                "the binding record has missing or unknown members",
            ));
        }
        let schema = take_str(members, "schema")?;
        if schema != BINDING_SCHEMA {
            return Err(BindingRecordError::Schema(schema));
        }
        let owner_kind = match take_str(members, "owner_kind")?.as_str() {
            "personal" => wire::OwnerKind::Personal,
            "organization" => wire::OwnerKind::Organization,
            _ => {
                return Err(BindingRecordError::Identity(
                    "owner kind is not a known spelling",
                ));
            }
        };
        Ok(Self {
            schema,
            owner_id: take_str(members, "owner_id")?,
            owner_kind,
            owner_namespace: take_str(members, "owner_namespace")?,
            bucket_id: take_str(members, "bucket_id")?,
            bucket_name: take_str(members, "bucket_name")?,
            workspace_id: take_uuid(members, "workspace_id")?,
            root_item_id: take_uuid(members, "root_item_id")?,
            bootstrap: BootstrapIds::from_value(take_member(members, "bootstrap")?)?,
        })
    }

    /// Full identity validation of a decoded or newly built record.
    pub fn validate(&self) -> Result<(), BindingRecordError> {
        self.bootstrap.validate()?;
        if self.workspace_id.is_nil() {
            return Err(BindingRecordError::Identity("workspace id"));
        }
        if self.root_item_id.is_nil() {
            return Err(BindingRecordError::Identity("root item id"));
        }
        OwnerId::new(self.owner_id.clone())
            .map_err(|_| BindingRecordError::Identity("owner id"))?;
        Namespace::new(self.owner_namespace.clone())
            .map_err(|_| BindingRecordError::Identity("owner namespace"))?;
        BucketId::new(self.bucket_id.clone())
            .map_err(|_| BindingRecordError::Identity("bucket id"))?;
        BucketName::new(self.bucket_name.clone())
            .map_err(|_| BindingRecordError::Identity("bucket name"))?;
        Ok(())
    }
}

/// The canonical RFC 3339 UTC timestamp of "now" in the core record format.
fn now_100ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64 / 100 + 116_444_736_000_000_000)
        .unwrap_or(116_444_736_000_000_000)
}

/// The one accepted spelling of an identifier inside a canonical document.
fn canonical_uuid(id: Uuid) -> Result<String, BindingRecordError> {
    if id.is_nil() {
        return Err(BindingRecordError::Identity("identifier is nil"));
    }
    Ok(id.hyphenated().to_string())
}

fn take_member<'a>(
    members: &'a [(String, format::Value)],
    name: &str,
) -> Result<&'a format::Value, BindingRecordError> {
    let mut found = members.iter().filter(|(key, _)| key == name);
    let value = found.next().ok_or(BindingRecordError::Malformed(
        "the document has missing members",
    ))?;
    if found.next().is_some() {
        return Err(BindingRecordError::Malformed(
            "the document has duplicate members",
        ));
    }
    Ok(&value.1)
}

fn take_str(members: &[(String, format::Value)], name: &str) -> Result<String, BindingRecordError> {
    match take_member(members, name)? {
        format::Value::Str(text) => Ok(text.clone()),
        _ => Err(BindingRecordError::Malformed(
            "a document member is not a string",
        )),
    }
}

fn take_uuid(members: &[(String, format::Value)], name: &str) -> Result<Uuid, BindingRecordError> {
    let text = take_str(members, name)?;
    let id = Uuid::parse_str(&text).map_err(|_| {
        BindingRecordError::Identity("identifier is not a canonical lowercase UUID")
    })?;
    if id.is_nil() || id.hyphenated().to_string() != text {
        return Err(BindingRecordError::Identity(
            "identifier is not a canonical lowercase UUID",
        ));
    }
    Ok(id)
}

fn owner_kind_text(kind: wire::OwnerKind) -> &'static str {
    match kind {
        wire::OwnerKind::Personal => "personal",
        wire::OwnerKind::Organization => "organization",
    }
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// What one complete namespace observation means for setup.
#[derive(Clone, Debug)]
pub(crate) enum WorkspaceState {
    /// Neither binding, `HEAD`, nor any other control data exists: enabling
    /// creates `.hfdrive/` and leaves every ordinary object exactly in place.
    Enable,
    /// A valid binding record without a `HEAD`: a recognized interrupted
    /// enable whose persisted identities a fresh review may resume.
    ResumableBootstrap(WorkspaceBindingRecord),
    /// A valid committed `HEAD`: connect to the existing managed workspace.
    /// The binding record may still be completed after review.
    Established {
        head: HeadV1,
        binding: Option<WorkspaceBindingRecord>,
    },
}

impl WorkspaceState {
    /// True when this state enables HFDrive on the bucket (an empty namespace
    /// or a recognized interrupted enable); false for an existing workspace.
    pub fn enable(&self) -> bool {
        !matches!(self, Self::Established { .. })
    }

    /// The stable root identity fixed by the remote state, when it has one.
    pub fn root_item_id(&self) -> Option<ItemId> {
        match self {
            Self::Enable => None,
            Self::ResumableBootstrap(record) => ItemId::from_uuid(record.root_item_id).ok(),
            Self::Established { head, .. } => Some(head.root_item_id),
        }
    }

    /// The observed binding record, when one exists and is valid.
    pub fn binding_record(&self) -> Option<&WorkspaceBindingRecord> {
        match self {
            Self::Enable => None,
            Self::ResumableBootstrap(record) => Some(record),
            Self::Established { binding, .. } => binding.as_ref(),
        }
    }
}

/// Why the bucket cannot be enabled or connected. Every message names the
/// exact observed paths; nothing is deleted, overwritten or hidden.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NamespaceRejection {
    pub reason: String,
    pub paths: Vec<String>,
    /// Complete-inventory/direct-read disagreement is transient observation
    /// evidence: the caller must review a fresh coherent snapshot, not treat it
    /// as foreign data or authorization to initialize/create control records.
    pub refresh_required: bool,
}

fn advanced_bootstrap_entries(
    entries: &[InventoryEntry],
    record: &WorkspaceBindingRecord,
) -> Vec<String> {
    let bootstrap_commit = format!(".hfdrive/commits/{}.json", record.bootstrap.commit_id);
    let expected_catalog = ItemId::from_uuid(record.root_item_id)
        .ok()
        .and_then(|root| {
            record.bootstrap.operation().ok().and_then(|operation| {
                crate::sync::publish::initial_catalog_page_digest(root, operation).ok()
            })
        })
        .map(|digest| format!(".hfdrive/catalog/{digest}.json"));
    let mut advanced: Vec<String> = entries
        .iter()
        .filter(|entry| {
            if !entry.is_file {
                return false;
            }
            entry.key.starts_with(".hfdrive/objects/")
                || entry.key.starts_with(".hfdrive/versions/")
                || entry.key.starts_with(".hfdrive/sync/entries/")
                || (entry.key.starts_with(".hfdrive/commits/") && entry.key != bootstrap_commit)
                || (entry.key.starts_with(".hfdrive/catalog/")
                    && Some(entry.key.as_str()) != expected_catalog.as_deref())
        })
        .map(|entry| entry.key.clone())
        .collect();
    advanced.sort();
    advanced
}

/// Pure classification of one complete namespace observation.
///
/// - neither binding, `HEAD` nor other control data → [`WorkspaceState::Enable`]
///   (ordinary objects are allowed and stay exactly where they are);
/// - a valid binding record without `HEAD` →
///   [`WorkspaceState::ResumableBootstrap`] with the record's persisted ids;
/// - a valid committed `HEAD` → [`WorkspaceState::Established`]
///   (the binding record may be completed after review);
/// - anything else — reserved-root conflicts, foreign control data,
///   incompatible records, or established control data without a binding or
///   `HEAD` — is rejected. A missing established control record is never an
///   invitation to initialize over it.
pub(crate) fn classify_namespace(
    entries: &[InventoryEntry],
    head: &HeadState,
    binding: &BindingState,
) -> Result<WorkspaceState, NamespaceRejection> {
    let conflicts = reserved_conflicts(entries);
    if !conflicts.is_empty() {
        return Err(NamespaceRejection {
            reason: "a root name collides with the reserved .hfdrive namespace on Windows"
                .to_owned(),
            paths: conflicts,
            refresh_required: false,
        });
    }
    let foreign: Vec<String> = entries
        .iter()
        .filter(|entry| root_placement(&entry.key, entry.is_file) == RootPlacement::Control)
        .filter(|entry| !control_key_known(&entry.key, entry.is_file))
        .map(|entry| entry.key.clone())
        .collect();
    if !foreign.is_empty() {
        return Err(NamespaceRejection {
            reason:
                "the reserved namespace holds foreign control data this build does not understand"
                    .to_owned(),
            paths: foreign,
            refresh_required: false,
        });
    }
    // The complete listing and direct reads are separate observations. Any
    // disagreement about control-record presence is not an empty namespace:
    // it proves the review did not see one coherent bucket state. Fail before
    // classification can turn a listed-but-directly-missing HEAD/binding into
    // initialization or a conditional create.
    let listed_head = entries
        .iter()
        .any(|entry| entry.is_file && entry.key == HEAD_KEY);
    let listed_binding = entries
        .iter()
        .any(|entry| entry.is_file && entry.key == BINDING_KEY);
    let mut contradictory = Vec::new();
    if listed_head && matches!(head, HeadState::Missing) {
        contradictory.push(HEAD_KEY.to_owned());
    }
    if listed_binding && matches!(binding, BindingState::Absent) {
        contradictory.push(BINDING_KEY.to_owned());
    }
    if !contradictory.is_empty() {
        return Err(NamespaceRejection {
            reason: "the complete inventory contradicts the direct control reads; refresh the review before any enable or connect".to_owned(),
            paths: contradictory,
            refresh_required: true,
        });
    }

    let control_present = entries
        .iter()
        .any(|entry| root_placement(&entry.key, entry.is_file) == RootPlacement::Control);
    match (head, binding) {
        (HeadState::Record(head), BindingState::Absent) => Ok(WorkspaceState::Established {
            head: head.clone(),
            binding: None,
        }),
        (HeadState::Record(head), BindingState::Record(record)) => {
            if record.workspace_id != *head.workspace_id.as_uuid()
                || record.root_item_id != *head.root_item_id.as_uuid()
            {
                return Err(NamespaceRejection {
                    reason: "the binding record and the committed HEAD name different workspaces"
                        .to_owned(),
                    paths: vec![BINDING_KEY.to_owned(), HEAD_KEY.to_owned()],
                    refresh_required: false,
                });
            }
            Ok(WorkspaceState::Established {
                head: head.clone(),
                binding: Some(record.as_ref().clone()),
            })
        }
        (HeadState::Record(_), BindingState::Invalid(detail)) => Err(NamespaceRejection {
            reason: format!("the binding record is not valid: {detail}"),
            paths: vec![BINDING_KEY.to_owned()],
            refresh_required: false,
        }),
        (HeadState::Missing, BindingState::Record(record)) => {
            let advanced = advanced_bootstrap_entries(entries, record);
            if advanced.is_empty() {
                Ok(WorkspaceState::ResumableBootstrap(record.as_ref().clone()))
            } else {
                Err(NamespaceRejection {
                    reason: "HEAD is missing from a workspace with retained post-bootstrap history; the initial catalog is never restored over it".to_owned(),
                    paths: advanced,
                    refresh_required: false,
                })
            }
        }
        (HeadState::Missing, BindingState::Absent) => {
            if control_present {
                // Established control data whose binding and HEAD are both
                // missing is never reinitialized over.
                let mut keys: Vec<String> = entries
                    .iter()
                    .filter(|entry| {
                        root_placement(&entry.key, entry.is_file) == RootPlacement::Control
                    })
                    .map(|entry| entry.key.clone())
                    .collect();
                keys.sort();
                Err(NamespaceRejection {
                    reason: "the reserved namespace holds established control data without a binding record or HEAD; it is never reinitialized"
                        .to_owned(),
                    paths: keys,
                    refresh_required: false,
                })
            } else {
                Ok(WorkspaceState::Enable)
            }
        }
        (HeadState::Missing, BindingState::Invalid(detail)) => Err(NamespaceRejection {
            reason: format!("the binding record is not valid: {detail}"),
            paths: vec![BINDING_KEY.to_owned()],
            refresh_required: false,
        }),
        (HeadState::TooLarge { size }, _) => Err(NamespaceRejection {
            reason: format!("the managed HEAD exceeds its format bound ({size} bytes)"),
            paths: vec![HEAD_KEY.to_owned()],
            refresh_required: false,
        }),
        (HeadState::Invalid(detail), _) => Err(NamespaceRejection {
            reason: detail.clone(),
            paths: vec![HEAD_KEY.to_owned()],
            refresh_required: false,
        }),
    }
}

/// Projects one classification rejection into the protocol error that names
/// the exact observed paths.
pub(crate) fn namespace_rejection(rejection: &NamespaceRejection) -> wire::ProtocolError {
    let mut message = rejection.reason.clone();
    if !rejection.paths.is_empty() {
        let shown: Vec<&str> = rejection.paths.iter().take(8).map(String::as_str).collect();
        message.push_str(&format!(": {}", shown.join(", ")));
        if rejection.paths.len() > shown.len() {
            message.push_str(", …");
        }
    }
    wire::ProtocolError {
        code: if rejection.refresh_required {
            wire::ProtocolErrorCode::PreviewChanged
        } else {
            wire::ProtocolErrorCode::Conflict
        },
        message,
        retry_after_ms: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key: &str) -> InventoryEntry {
        InventoryEntry {
            key: key.to_owned(),
            is_file: true,
            size: 3,
            content_id: "aabb".to_owned(),
            stamp: "100|2026-12-03T00:00:00Z".to_owned(),
        }
    }

    /// An ordinary object whose bytes have no content identity.
    fn unproven(key: &str) -> InventoryEntry {
        InventoryEntry {
            content_id: String::new(),
            ..entry(key)
        }
    }

    fn directory(key: &str) -> InventoryEntry {
        InventoryEntry {
            is_file: false,
            ..entry(key)
        }
    }

    fn ids() -> BootstrapIds {
        BootstrapIds {
            operation_id: Uuid::from_bytes([1; 16]),
            commit_id: Uuid::from_bytes([2; 16]),
            generation_id: Uuid::from_bytes([3; 16]),
            probe_run_id: Uuid::from_bytes([4; 16]),
            author_device_id: Some(Uuid::from_bytes([6; 16])),
            created_at: "2026-12-03T00:00:00Z".to_owned(),
        }
    }

    fn drive_binding() -> DriveBinding {
        DriveBinding {
            account_key: hfdrive_core::ids::AccountKey::from_subject(
                "https://huggingface.co",
                "subject-fixture",
            ),
            workspace_id: hfdrive_core::ids::WorkspaceId::from_uuid(Uuid::from_bytes([9; 16]))
                .unwrap(),
            bucket: hfdrive_core::storage::BucketBinding {
                owner_namespace: Namespace::new("alice".to_owned()).unwrap(),
                owner_id: OwnerId::new("owner-stable-1".to_owned()).unwrap(),
                owner_kind: hfdrive_core::storage::OwnerKind::Personal,
                bucket_name: BucketName::new("bucket-name-1".to_owned()).unwrap(),
                bucket_id: BucketId::new("bucket-stable-1".to_owned()).unwrap(),
            },
            prefix: RemotePrefix::workspace(),
        }
    }

    fn record() -> WorkspaceBindingRecord {
        WorkspaceBindingRecord::new(
            &drive_binding(),
            ItemId::from_uuid(Uuid::from_bytes([5; 16])).unwrap(),
            &ids(),
        )
    }

    fn head() -> HeadV1 {
        HeadV1 {
            format: format::FORMAT_NAME.to_owned(),
            schema_version: format::SCHEMA_VERSION,
            workspace_id: drive_binding().workspace_id,
            root_item_id: ItemId::from_uuid(Uuid::from_bytes([5; 16])).unwrap(),
            commit_id: CommitId::from_uuid(Uuid::from_bytes([2; 16])).unwrap(),
            generation: GenerationId::from_uuid(Uuid::from_bytes([3; 16])).unwrap(),
            required_features: format::required_features(),
        }
    }

    // ---- empty and populated enable ----

    #[test]
    fn empty_bucket_with_no_control_data_enables() {
        let state = classify_namespace(&[], &HeadState::Missing, &BindingState::Absent).unwrap();
        assert!(state.enable());
        assert!(state.root_item_id().is_none());
        assert!(state.binding_record().is_none());
    }

    #[test]
    fn listed_control_records_with_direct_absence_require_fresh_review() {
        let inventory = vec![entry(HEAD_KEY), entry(BINDING_KEY)];
        let rejection = classify_namespace(&inventory, &HeadState::Missing, &BindingState::Absent)
            .expect_err("listed HEAD/binding cannot disappear into an Enable decision");
        assert!(rejection.refresh_required);
        assert_eq!(
            rejection.paths,
            vec![HEAD_KEY.to_owned(), BINDING_KEY.to_owned()]
        );
        assert_eq!(
            namespace_rejection(&rejection).code,
            wire::ProtocolErrorCode::PreviewChanged
        );
    }

    #[test]
    fn populated_ordinary_bucket_still_enables_and_ordinary_files_are_counted() {
        // Root HEAD/objects, a root dotfile and a nested .hfdrive are user data.
        let entries = vec![
            entry("HEAD"),
            entry("objects"),
            entry(".hfdrive-notes"),
            entry("team/.hfdrive/readme"),
            entry("photos/cat.jpg"),
            directory("photos"),
        ];
        let state =
            classify_namespace(&entries, &HeadState::Missing, &BindingState::Absent).unwrap();
        assert!(state.enable());
        assert_eq!(ordinary_file_count(&entries), 5);
        assert_eq!(ordinary_entries(&entries).len(), 6);
        assert!(reserved_conflicts(&entries).is_empty());
    }

    // ---- reserved roots and foreign control data ----

    #[test]
    fn root_file_named_hfdrive_is_rejected_by_exact_path() {
        let rejection = classify_namespace(
            &[entry(".hfdrive")],
            &HeadState::Missing,
            &BindingState::Absent,
        )
        .unwrap_err();
        assert_eq!(rejection.paths, vec![".hfdrive".to_owned()]);
        // A directory marker for the namespace itself is not a conflict.
        assert_eq!(root_placement(".hfdrive", false), RootPlacement::Control);
    }

    #[test]
    fn case_equivalent_reserved_roots_are_rejected_by_exact_path() {
        let rejection = classify_namespace(
            &[entry(".HFDrive/x"), directory(".HfDrive")],
            &HeadState::Missing,
            &BindingState::Absent,
        )
        .unwrap_err();
        assert_eq!(
            rejection.paths,
            vec![".HFDrive/x".to_owned(), ".HfDrive".to_owned()]
        );
        // Near misses stay ordinary user data.
        assert_eq!(
            root_placement(".hfdrive-notes", true),
            RootPlacement::Ordinary
        );
        assert_eq!(
            root_placement("team/.hfdrive/readme", true),
            RootPlacement::Ordinary
        );
        assert_eq!(root_placement("HFdrive/x", true), RootPlacement::Ordinary);
    }

    #[test]
    fn unknown_hfdrive_contents_are_rejected_even_beside_a_valid_head() {
        for (head, binding) in [
            (HeadState::Missing, BindingState::Absent),
            (HeadState::Record(head()), BindingState::Absent),
        ] {
            let rejection =
                classify_namespace(&[entry(".hfdrive/notes.txt")], &head, &binding).unwrap_err();
            assert!(rejection.reason.contains("foreign control data"));
            assert_eq!(rejection.paths, vec![".hfdrive/notes.txt".to_owned()]);
        }
    }

    #[test]
    fn sync_entry_inspection_rejects_noncanonical_names_and_preserves_valid_entries() {
        let valid = ".hfdrive/sync/entries/ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb.json";
        let foreign = ".hfdrive/sync/entries/notes.json";
        let rejection = classify_namespace(
            &[entry(valid), entry(foreign)],
            &HeadState::Record(head()),
            &BindingState::Absent,
        )
        .unwrap_err();
        assert!(rejection.reason.contains("foreign control data"));
        assert_eq!(rejection.paths, vec![foreign.to_owned()]);

        let state = classify_namespace(
            &[entry(valid)],
            &HeadState::Record(head()),
            &BindingState::Absent,
        )
        .unwrap();
        assert!(matches!(state, WorkspaceState::Established { .. }));
    }

    #[test]
    fn established_control_data_without_binding_or_head_is_never_reinitialized() {
        let entries = [
            entry(".hfdrive/objects/02020202-0202-4020-8020-020202020202"),
            entry(".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/record"),
        ];
        let rejection =
            classify_namespace(&entries, &HeadState::Missing, &BindingState::Absent).unwrap_err();
        assert!(rejection.reason.contains("never reinitialized"));
        assert_eq!(rejection.paths.len(), 2);
    }

    #[test]
    fn known_control_keys_are_recognized_from_one_shared_grammar() {
        assert!(control_key_known(".hfdrive", false));
        assert!(control_key_known(".hfdrive/HEAD", true));
        assert!(control_key_known(".hfdrive/sync/binding.json", true));
        assert!(control_key_known(
            ".hfdrive/sync/entries/ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb.json",
            true
        ));
        assert!(control_key_known(
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/objects/abc",
            true
        ));
        assert!(control_key_known(
            ".hfdrive/objects/02020202-0202-4020-8020-020202020202",
            true
        ));
        assert!(control_key_known(
            ".hfdrive/versions/02020202-0202-4020-8020-020202020202.json",
            true
        ));
        assert!(control_key_known(
            ".hfdrive/catalog/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json",
            true
        ));
        assert!(control_key_known(
            ".hfdrive/commits/02020202-0202-4020-8020-020202020202.json",
            true
        ));
        for directory in [
            ".hfdrive/sync",
            ".hfdrive/sync/entries",
            ".hfdrive/objects",
            ".hfdrive/versions",
            ".hfdrive/catalog",
            ".hfdrive/commits",
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f",
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/objects",
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/records",
        ] {
            assert!(
                control_key_known(directory, false),
                "rejected directory {directory}"
            );
        }
        assert!(!control_key_known(".hfdrive", true));
        assert!(!control_key_known(".hfdrive/objects", true));
        assert!(!control_key_known(".hfdrive/HEAD", false));
        assert!(!control_key_known(".hfdrive/notes.txt", true));
        assert!(!control_key_known(".hfdrive/sync/other.json", true));
        assert!(!control_key_known(".hfdrive/sync/entries/a/b.json", true));
        assert!(!control_key_known(
            ".hfdrive/probes/not-a-uuid/record",
            true
        ));
        assert!(!control_key_known(
            ".hfdrive/probes/2F0D5B2C-6A41-4C2B-9A1A-1B1F1B1F1B1F/record",
            true
        ));
        assert!(!control_key_known(".hfdrive/objects/", true));
        assert!(!control_key_known(".hfdrive/objects/notes.txt", true));
        assert!(!control_key_known(".hfdrive/catalog/notes.json", true));
    }

    #[test]
    fn foreign_immutable_filenames_are_rejected_exactly_beside_a_valid_head() {
        for foreign in [".hfdrive/objects/notes.txt", ".hfdrive/catalog/notes.json"] {
            let rejection = classify_namespace(
                &[entry(foreign)],
                &HeadState::Record(head()),
                &BindingState::Absent,
            )
            .unwrap_err();
            assert!(rejection.reason.contains("foreign control data"));
            assert_eq!(rejection.paths, vec![foreign.to_owned()]);
        }
    }

    // ---- existing workspace, bootstrap resume, foreign disagreements ----

    #[test]
    fn managed_directory_markers_do_not_make_a_valid_workspace_foreign() {
        let entries = [
            directory(".hfdrive"),
            directory(".hfdrive/sync"),
            directory(".hfdrive/objects"),
            directory(".hfdrive/versions"),
            directory(".hfdrive/catalog"),
            directory(".hfdrive/commits"),
        ];
        let state = classify_namespace(
            &entries,
            &HeadState::Record(head()),
            &BindingState::Absent,
        )
        .unwrap();
        assert!(matches!(state, WorkspaceState::Established { .. }));
    }

    #[test]
    fn valid_head_connects_and_the_binding_may_be_completed_after_review() {
        let state = classify_namespace(
            &[],
            &HeadState::Record(head()),
            &BindingState::Absent,
        )
        .unwrap();
        assert!(!state.enable());
        assert!(state.binding_record().is_none());
        assert_eq!(
            state.root_item_id(),
            Some(ItemId::from_uuid(Uuid::from_bytes([5; 16])).unwrap())
        );
    }

    #[test]
    fn valid_head_with_matching_binding_connects() {
        let state = classify_namespace(
            &[entry(".hfdrive/sync/binding.json"), entry(".hfdrive/HEAD")],
            &HeadState::Record(head()),
            &BindingState::Record(Box::new(record())),
        )
        .unwrap();
        assert!(!state.enable());
        assert_eq!(state.binding_record(), Some(&record()));
    }

    #[test]
    fn valid_binding_without_head_is_a_resumable_bootstrap_with_the_same_ids() {
        let bootstrap_commit = format!(".hfdrive/commits/{}.json", record().bootstrap.commit_id);
        let entries = [
            entry(".hfdrive/sync/binding.json"),
            entry(".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/record"),
            InventoryEntry {
                key: bootstrap_commit,
                is_file: true,
                size: 1,
                content_id: String::new(),
                stamp: String::new(),
            },
        ];
        let state = classify_namespace(
            &entries,
            &HeadState::Missing,
            &BindingState::Record(Box::new(record())),
        )
        .unwrap();
        assert!(state.enable());
        let resumed = state.binding_record().unwrap();
        assert_eq!(
            resumed.bootstrap,
            ids(),
            "a resume reuses the persisted identities"
        );
        assert_eq!(
            resumed.bootstrap.operation().unwrap().as_uuid(),
            &ids().operation_id
        );
    }

    #[test]
    fn missing_head_with_retained_history_never_republishes_the_initial_catalog() {
        for retained in [
            ".hfdrive/objects/02020202-0202-4020-8020-020202020202",
            ".hfdrive/versions/02020202-0202-4020-8020-020202020202.json",
            ".hfdrive/sync/entries/ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb.json",
            ".hfdrive/commits/03030303-0303-4030-8030-030303030303.json",
        ] {
            let rejection = classify_namespace(
                &[entry(retained)],
                &HeadState::Missing,
                &BindingState::Record(Box::new(record())),
            )
            .unwrap_err();
            assert!(rejection.reason.contains("post-bootstrap history"));
            assert_eq!(rejection.paths, vec![retained.to_owned()]);
        }
        let expected = crate::sync::publish::initial_catalog_page_digest(
            ItemId::from_uuid(Uuid::from_bytes([5; 16])).unwrap(),
            ids().operation().unwrap(),
        )
        .unwrap();
        let expected_key = format!(".hfdrive/catalog/{expected}.json");
        assert!(
            classify_namespace(
                &[entry(&expected_key)],
                &HeadState::Missing,
                &BindingState::Record(Box::new(record())),
            )
            .unwrap()
            .enable(),
            "the exact bound initial page is a resumable bootstrap"
        );

        // One differently named but fully canonical page is not the bound
        // initialization. Classification refuses before Connect can plan any
        // HEAD initialization write.
        let foreign = ".hfdrive/catalog/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json";
        let rejection = classify_namespace(
            &[entry(foreign)],
            &HeadState::Missing,
            &BindingState::Record(Box::new(record())),
        )
        .unwrap_err();
        assert!(rejection.reason.contains("post-bootstrap history"));
        assert_eq!(rejection.paths, vec![foreign.to_owned()]);
    }

    #[test]
    fn binding_and_head_workspace_disagreement_is_foreign() {
        let mut other = record();
        other.workspace_id = Uuid::from_bytes([8; 16]);
        let rejection = classify_namespace(
            &[],
            &HeadState::Record(head()),
            &BindingState::Record(Box::new(other)),
        )
        .unwrap_err();
        assert!(rejection.reason.contains("different workspaces"));
    }

    #[test]
    fn incompatible_head_and_binding_shapes_are_rejected() {
        let rejection =
            classify_namespace(&[], &HeadState::TooLarge { size: 9 }, &BindingState::Absent)
                .unwrap_err();
        assert!(rejection.reason.contains("exceeds its format bound"));
        let rejection = classify_namespace(
            &[],
            &HeadState::Missing,
            &BindingState::Invalid("not the expected versioned document".to_owned()),
        )
        .unwrap_err();
        assert!(rejection.reason.contains("binding record is not valid"));
    }

    // ---- binding record and bootstrap ids ----

    #[test]
    fn binding_record_round_trips_in_canonical_bytes_and_rejects_altered_documents() {
        let record = record();
        let bytes = record.encode().unwrap();
        assert!(bytes.len() <= MAX_BINDING_BYTES);
        // Canonical bytes: compact, sorted members, one spelling per value.
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("{\"bootstrap\":{"), "{text}");
        assert_eq!(WorkspaceBindingRecord::decode(&bytes).unwrap(), record);
        assert!(record.covers(&drive_binding()));
        // Re-encoding observed bytes reproduces them exactly.
        assert_eq!(
            WorkspaceBindingRecord::decode(&bytes)
                .unwrap()
                .encode()
                .unwrap(),
            bytes
        );

        let mut other = drive_binding();
        other.workspace_id =
            hfdrive_core::ids::WorkspaceId::from_uuid(Uuid::from_bytes([7; 16])).unwrap();
        assert!(!record.covers(&other));

        assert_eq!(
            WorkspaceBindingRecord::decode(&vec![0u8; MAX_BINDING_BYTES + 1]),
            Err(BindingRecordError::TooLarge)
        );
        // Missing and unknown members are not this record.
        assert_eq!(
            WorkspaceBindingRecord::decode(b"{\"schema\":\"hfdrive-binding-v1\"}"),
            Err(BindingRecordError::Malformed(
                "the binding record has missing or unknown members"
            ))
        );
        let with_extra = text.replace(",\"owner_id\"", ",\"extra\":1,\"owner_id\"");
        assert_eq!(
            WorkspaceBindingRecord::decode(with_extra.as_bytes()),
            Err(BindingRecordError::Malformed(
                "the binding record has missing or unknown members"
            ))
        );
    }

    #[test]
    fn legacy_bindings_decode_and_new_author_evidence_is_validated() {
        let mut legacy = record();
        legacy.bootstrap.author_device_id = None;
        let bytes = legacy.encode().unwrap();
        assert!(
            !String::from_utf8(bytes.clone())
                .unwrap()
                .contains("author_device_id")
        );
        assert_eq!(WorkspaceBindingRecord::decode(&bytes).unwrap(), legacy);
        assert_eq!(
            WorkspaceBindingRecord::decode(&bytes)
                .unwrap()
                .encode()
                .unwrap(),
            bytes,
            "legacy canonical bytes remain byte-identical"
        );

        let text = String::from_utf8(record().encode().unwrap()).unwrap();
        let nil_author = text.replace(
            "06060606-0606-0606-0606-060606060606",
            "00000000-0000-0000-0000-000000000000",
        );
        assert!(matches!(
            WorkspaceBindingRecord::decode(nil_author.as_bytes()),
            Err(BindingRecordError::Identity(_))
        ));
    }

    #[test]
    fn binding_records_reject_noncanonical_spellings_verbatim() {
        let record = record();
        let text = String::from_utf8(record.encode().unwrap()).unwrap();

        // Insignificant whitespace anywhere is never normalized.
        let spaced = text.replace(':', ": ").replace(',', ", ");
        assert!(matches!(
            WorkspaceBindingRecord::decode(spaced.as_bytes()),
            Err(BindingRecordError::Malformed(_))
        ));
        let padded = format!(" {text}");
        assert!(matches!(
            WorkspaceBindingRecord::decode(padded.as_bytes()),
            Err(BindingRecordError::Malformed(_))
        ));

        // Reordered members are not canonical spellings.
        let schema_member = format!(",\"schema\":\"{BINDING_SCHEMA}\"");
        let body = text.strip_prefix('{').unwrap();
        let without_schema = body.replace(&schema_member, "");
        let reordered = format!("{{\"schema\":\"{BINDING_SCHEMA}\",{without_schema}");
        assert!(matches!(
            WorkspaceBindingRecord::decode(reordered.as_bytes()),
            Err(BindingRecordError::Malformed(_))
        ));

        // A non-minimal escape spelling of an otherwise identical string.
        let escaped = text.replace("\"alice\"", "\"\\u0061lice\"");
        assert!(matches!(
            WorkspaceBindingRecord::decode(escaped.as_bytes()),
            Err(BindingRecordError::Malformed(_))
        ));

        // A wrong schema is named explicitly, never adopted.
        let wrong_schema = text.replace(BINDING_SCHEMA, "other-v1");
        assert!(matches!(
            WorkspaceBindingRecord::decode(wrong_schema.as_bytes()),
            Err(BindingRecordError::Schema(_))
        ));
    }

    #[test]
    fn binding_records_reject_nil_ids_and_noncanonical_timestamps() {
        let mut nil_operation = record();
        nil_operation.bootstrap.operation_id = Uuid::nil();
        assert!(matches!(
            nil_operation.encode(),
            Err(BindingRecordError::Identity(_))
        ));

        let mut bad_time = record();
        bad_time.bootstrap.created_at = "2026-12-03T00:00:00.000Z".to_owned();
        assert!(matches!(
            bad_time.encode(),
            Err(BindingRecordError::Identity(_))
        ));
        assert!(matches!(
            bad_time.bootstrap.validate(),
            Err(BindingRecordError::Identity(_))
        ));

        let mut nil_root = record();
        nil_root.root_item_id = Uuid::nil();
        assert!(matches!(
            nil_root.encode(),
            Err(BindingRecordError::Identity(_))
        ));

        // A canonical document with a noncanonical timestamp is rejected on
        // decode before it could ever reach initialization.
        let record = record();
        let text = String::from_utf8(record.encode().unwrap()).unwrap();
        let tampered = text.replace("2026-12-03T00:00:00Z", "2026-12-03 00:00:00");
        assert!(matches!(
            WorkspaceBindingRecord::decode(tampered.as_bytes()),
            Err(BindingRecordError::Identity(_))
        ));
    }

    #[test]
    fn fresh_bootstrap_ids_are_distinct_valid_and_never_invented_twice() {
        let first = BootstrapIds::fresh();
        let second = BootstrapIds::fresh();
        first.validate().unwrap();
        assert_ne!(first.operation_id, second.operation_id);
        assert_ne!(first.commit_id, second.commit_id);
        assert_ne!(first.generation_id, second.generation_id);
        assert_ne!(first.probe_run_id, second.probe_run_id);
        assert!(!first.created_at.is_empty());
    }

    #[test]
    fn every_created_control_key_stays_under_the_reserved_namespace() {
        // The single binding record, probe fixtures and every immutable
        // managed record are created below `.hfdrive/` — never at a user path.
        assert_eq!(BINDING_KEY, ControlKey::binding().as_str());
        assert!(BINDING_KEY.starts_with(".hfdrive/"));
        assert!(HEAD_KEY.starts_with(".hfdrive/"));
        let probe = ProbeKey::new(Uuid::from_bytes([1; 16]), "objects/abc").unwrap();
        assert!(probe.as_str().starts_with(".hfdrive/"));
        let prefix = RemotePrefix::workspace();
        assert_eq!(prefix.as_str(), ".hfdrive");
        assert!(prefix.head_key().as_str().starts_with(".hfdrive/"));
        for record in [
            hfdrive_core::storage::ImmutableKey::Payload(
                hfdrive_core::ids::UploadId::from_uuid(Uuid::from_bytes([5; 16])).unwrap(),
            ),
            hfdrive_core::storage::ImmutableKey::Version(
                hfdrive_core::ids::VersionId::from_uuid(Uuid::from_bytes([2; 16])).unwrap(),
            ),
            hfdrive_core::storage::ImmutableKey::Catalog(Sha256Digest::from_bytes([3; 32])),
            hfdrive_core::storage::ImmutableKey::Commit(
                CommitId::from_uuid(Uuid::from_bytes([4; 16])).unwrap(),
            ),
        ] {
            assert!(
                prefix
                    .immutable_key(record)
                    .as_str()
                    .starts_with(".hfdrive/")
            );
        }
        // And nothing outside the reserved namespace is ever control data.
        for key in [
            "HEAD",
            "objects/x",
            ".hfdrive-notes",
            "team/.hfdrive/readme",
        ] {
            assert_eq!(root_placement(key, true), RootPlacement::Ordinary, "{key}");
        }
    }

    // ---- changed ordinary inventory ----

    #[test]
    fn ordinary_fingerprint_is_order_independent_and_change_sensitive() {
        let base = [entry("a.txt"), entry("photos/cat.jpg")];
        let reordered = [entry("photos/cat.jpg"), entry("a.txt")];
        assert_eq!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&reordered)
        );

        let grown = [entry("a.txt"), entry("photos/cat.jpg"), entry("b.txt")];
        assert_ne!(ordinary_fingerprint(&base), ordinary_fingerprint(&grown));

        let mut resized = base.clone();
        resized[0].size = 4;
        assert_ne!(ordinary_fingerprint(&base), ordinary_fingerprint(&resized));

        let mut reuploaded = base.clone();
        reuploaded[0].content_id = "ccdd".to_owned();
        assert_ne!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&reuploaded)
        );

        // Control-namespace churn (probe fixtures, staged records) is not a
        // reviewed namespace change.
        let mut with_probes = base.to_vec();
        with_probes.push(entry(
            ".hfdrive/probes/2f0d5b2c-6a41-4c2b-9a1a-1b1f1b1f1b1f/record",
        ));
        assert_eq!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&with_probes)
        );

        // A new reserved-root conflict always changes the fingerprint.
        let mut conflicted = base.to_vec();
        conflicted.push(entry(".HFDrive"));
        assert_ne!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&conflicted)
        );
    }

    #[test]
    fn content_without_identity_is_never_fingerprinted_as_proven_stable() {
        let base = [unproven("a.txt"), entry("b.txt")];
        // Same key, same size, no content identity: the observation stamp is
        // the only evidence, so a same-size edit never fingerprints unchanged.
        let mut edited = base.clone();
        edited[0].stamp = "200|2026-12-03T00:00:01Z".to_owned();
        assert_ne!(ordinary_fingerprint(&base), ordinary_fingerprint(&edited));
        // An identical re-observation stays equal.
        assert_eq!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&base.clone())
        );
        // The proven entry's stamp is irrelevant once its content identity is
        // known: content-addressed stability is what is claimed.
        let mut restamped = base.clone();
        restamped[1].stamp = "300|other".to_owned();
        assert_eq!(
            ordinary_fingerprint(&base),
            ordinary_fingerprint(&restamped)
        );

        // Unproven bytes are surfaced explicitly, not folded into stable.
        assert_eq!(unverified_content(&base), vec!["a.txt".to_owned()]);
        let mut two = base.to_vec();
        two.push(unproven("Z/z.txt"));
        assert_eq!(
            unverified_content(&two),
            vec!["Z/z.txt".to_owned(), "a.txt".to_owned()]
        );
    }
}
