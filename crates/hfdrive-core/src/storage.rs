//! Validated resource bindings and immutable transfer descriptors; no SDK types.
use crate::ids::{
    AccountKey, CommitId, SnapshotId, UploadId, VersionId, WorkspaceId, deserialize_id,
};
use crate::names::{NameError, collision_key, validate_name};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::{fmt, fmt::Write, ops::Range, path::PathBuf, str::FromStr};
use uuid::Uuid;

const MAX_KEY_BYTES: usize = 1024;

/// The single managed namespace of a bucket: every HF Drive control key, and
/// no ordinary user key, lives under `.hfdrive/`. Full managed keys begin
/// `.hfdrive/`; relative record references (`objects/<id>`, `HEAD`, …) are
/// spelled below this prefix.
pub const MANAGED_PREFIX: &str = ".hfdrive";

/// The owned capability-probe namespace of one run: `.hfdrive/probes/<run-id>`.
const PROBE_PREFIX: &str = ".hfdrive/probes/";

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum StorageValueError {
    #[error("invalid canonical relative storage key")]
    Key,
    #[error("invalid managed storage prefix")]
    Prefix,
    #[error("invalid canonical resource identity")]
    Identity,
    #[error("invalid lowercase hexadecimal digest or Xet identifier")]
    Digest,
    #[error("range is inverted or exceeds the immutable object")]
    Range,
}

fn validate_hex(value: &str) -> Result<(), StorageValueError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StorageValueError::Digest);
    }
    Ok(())
}

/// Application SHA-256, not an Xet identifier or an HTTP validator.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Sha256Digest([u8; 32]);
impl Sha256Digest {
    pub const fn from_bytes(value: [u8; 32]) -> Self {
        Self(value)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }
}
impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}
impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl FromStr for Sha256Digest {
    type Err = StorageValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        validate_hex(value)?;
        let mut bytes = [0; 32];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| StorageValueError::Digest)?;
        Ok(Self(bytes))
    }
}
impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_id(deserializer)
    }
}

macro_rules! text_value {
    ($name:ident, $validator:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);
        impl $name {
            pub fn new(value: String) -> Result<Self, StorageValueError> {
                $validator(&value)?;
                Ok(Self(value))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
            /// Validate a borrowed candidate without allocating an owned identifier.
            pub fn validate(value: &str) -> Result<(), StorageValueError> {
                $validator(value)
            }
        }
        impl FromStr for $name {
            type Err = StorageValueError;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                $validator(value)?;
                Ok(Self(value.to_owned()))
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

fn validate_resource_id(value: &str) -> Result<(), StorageValueError> {
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(StorageValueError::Identity);
    }
    Ok(())
}
fn validate_namespace(value: &str) -> Result<(), StorageValueError> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StorageValueError::Identity);
    }
    Ok(())
}
fn validate_bucket_name(value: &str) -> Result<(), StorageValueError> {
    if value.is_empty()
        || value.len() > 96
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StorageValueError::Identity);
    }
    Ok(())
}
fn key_shape_is_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_KEY_BYTES
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':' | '?' | '#' | '%'))
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}
fn validate_key(value: &str) -> Result<(), StorageValueError> {
    if key_shape_is_valid(value) {
        Ok(())
    } else {
        Err(StorageValueError::Key)
    }
}
fn validate_prefix(value: &str) -> Result<(), StorageValueError> {
    // Exactly two owned prefixes exist: the workspace root and one probe run.
    if value == MANAGED_PREFIX {
        return Ok(());
    }
    let Some(run_id) = value.strip_prefix(PROBE_PREFIX) else {
        return Err(StorageValueError::Prefix);
    };
    let canonical = run_id.len() == 36
        && !run_id.bytes().any(|b| b.is_ascii_uppercase())
        && Uuid::parse_str(run_id)
            .map(|id| !id.is_nil() && id.hyphenated().to_string() == run_id)
            .unwrap_or(false);
    if canonical {
        Ok(())
    } else {
        Err(StorageValueError::Prefix)
    }
}

text_value!(
    OwnerId,
    validate_resource_id,
    "Stable opaque HF owner identity, not its display namespace."
);
text_value!(
    BucketId,
    validate_resource_id,
    "Stable opaque HF bucket identity, not its current name."
);
text_value!(
    Namespace,
    validate_namespace,
    "Verified canonical namespace; safe as one URL/DNS component."
);
text_value!(
    BucketName,
    validate_bucket_name,
    "Bare bucket name. The native adapter also applies the pinned SDK's creation rules."
);
text_value!(
    RelativeKey,
    validate_key,
    "Canonical bucket-relative key; no URL, traversal, or encoded-delimiter ambiguity."
);
text_value!(
    RemotePrefix,
    validate_prefix,
    "Owned managed prefix: the workspace root `.hfdrive` or one probe run namespace `.hfdrive/probes/<uuid>`. No other spelling is constructible."
);
text_value!(
    XetFileId,
    validate_hex,
    "Opaque native Xet file identifier in SDK hexadecimal spelling; never an application SHA-256."
);

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    Personal,
    Organization,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketBinding {
    pub bucket_id: BucketId,
    pub bucket_name: BucketName,
    pub owner_id: OwnerId,
    pub owner_kind: OwnerKind,
    pub owner_namespace: Namespace,
}

/// Exact authorization/namespace binding. Mutable display locators never replace stable IDs.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveBinding {
    pub account_key: AccountKey,
    pub bucket: BucketBinding,
    pub prefix: RemotePrefix,
    pub workspace_id: WorkspaceId,
}

/// The only four immutable v1 key shapes. HEAD cannot be passed as an immutable upload.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
pub enum ImmutableKey {
    Payload(UploadId),
    Version(VersionId),
    Catalog(Sha256Digest),
    Commit(CommitId),
}
impl ImmutableKey {
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Payload(_) => 44,
            Self::Version(_) => 50,
            Self::Catalog(_) => 77,
            Self::Commit(_) => 49,
        }
    }
}
impl fmt::Display for ImmutableKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Payload(id) => write!(f, "objects/{id}"),
            Self::Version(id) => write!(f, "versions/{id}.json"),
            Self::Catalog(id) => write!(f, "catalog/{id}.json"),
            Self::Commit(id) => write!(f, "commits/{id}.json"),
        }
    }
}
impl RemotePrefix {
    /// The workspace prefix `.hfdrive`; every managed record key of a normal
    /// workspace lives below it.
    pub fn workspace() -> Self {
        Self(MANAGED_PREFIX.to_owned())
    }
    /// The owned capability-probe namespace `.hfdrive/probes/<run-id>` of one
    /// probe run. The run id must be a non-nil UUID; its key spelling is the
    /// canonical lowercase hyphenated form.
    pub fn probe(run_id: Uuid) -> Result<Self, StorageValueError> {
        if run_id.is_nil() {
            return Err(StorageValueError::Prefix);
        }
        Ok(Self(format!("{PROBE_PREFIX}{run_id}")))
    }
    fn start_key(&self, suffix_len: usize) -> String {
        let mut key = String::with_capacity(self.0.len() + 1 + suffix_len);
        key.push_str(&self.0);
        key.push('/');
        key
    }
    /// The full bucket-relative key of one canonical relative suffix under
    /// this managed prefix (owned bookkeeping and capability fixture keys).
    /// Record keys use [`Self::head_key`] and [`Self::immutable_key`].
    pub fn key(&self, suffix: &str) -> Result<RelativeKey, StorageValueError> {
        RelativeKey::new(format!("{}/{suffix}", self.0))
    }
    pub fn immutable_key(&self, suffix: ImmutableKey) -> RelativeKey {
        let mut key = self.start_key(suffix.encoded_len());
        write!(&mut key, "{suffix}").expect("formatting into a String cannot fail");
        RelativeKey(key)
    }
    pub fn head_key(&self) -> RelativeKey {
        let mut key = self.start_key(4);
        key.push_str("HEAD");
        RelativeKey(key)
    }
    pub fn overlaps(&self, other: &Self) -> bool {
        fn contains(parent: &str, child: &str) -> bool {
            parent == child
                || child
                    .strip_prefix(parent)
                    .is_some_and(|suffix| suffix.starts_with('/'))
        }
        contains(&self.0, &other.0) || contains(&other.0, &self.0)
    }
}

/// Why a candidate is not an ordinary bucket path. Every variant names the
/// rule the candidate breaks; [`OrdinaryPathError`] carries the exact
/// rejected path.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum OrdinaryPathErrorKind {
    #[error("the path is empty")]
    Empty,
    #[error("a path component is empty")]
    EmptyComponent,
    #[error("a path component is a traversal reference")]
    Traversal,
    #[error("a path component is not a portable file name: {0}")]
    InvalidName(NameError),
    #[error("the root component is the reserved managed namespace")]
    ReservedNamespace,
    #[error("the path exceeds the bucket key length bound")]
    TooLong,
}

/// An ordinary bucket path was rejected. The error surfaces the exact
/// candidate path, verbatim and unrewritten.
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
#[error("invalid ordinary bucket path {path:?}: {kind}")]
pub struct OrdinaryPathError {
    /// The exact rejected candidate.
    pub path: String,
    pub kind: OrdinaryPathErrorKind,
}

/// The exact `/`-separated bucket key of one ordinary user object: a file in
/// the bucket tree outside the reserved managed namespace, spelled
/// `parent/…/name` with portable final components
/// ([`crate::names::validate_name`]).
///
/// Validation preserves the spelling exactly: Unicode, spaces, `%` and `#`
/// are literal, and nothing is normalized, case-folded or re-cased. Empty and
/// traversal components are rejected, and the first component must not be
/// `.hfdrive` or any Windows case/collision equivalent of it (that one
/// component names the managed namespace; nested names like
/// `team/.hfdrive/readme` are ordinary). This grammar is deliberately
/// distinct from [`RelativeKey`]'s internal key grammar.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct OrdinaryPath(String);

impl OrdinaryPath {
    /// Validates `path` and preserves it exactly.
    pub fn new(path: String) -> Result<Self, OrdinaryPathError> {
        Self::validate(&path)?;
        Ok(Self(path))
    }
    /// Validates a borrowed candidate without allocating an owned path. The
    /// error carries the exact candidate.
    pub fn validate(path: &str) -> Result<(), OrdinaryPathError> {
        fn reject(path: &str, kind: OrdinaryPathErrorKind) -> OrdinaryPathError {
            OrdinaryPathError {
                path: path.to_owned(),
                kind,
            }
        }
        if path.is_empty() {
            return Err(reject(path, OrdinaryPathErrorKind::Empty));
        }
        if path.len() > MAX_KEY_BYTES {
            return Err(reject(path, OrdinaryPathErrorKind::TooLong));
        }
        for component in path.split('/') {
            match component {
                "" => return Err(reject(path, OrdinaryPathErrorKind::EmptyComponent)),
                "." | ".." => return Err(reject(path, OrdinaryPathErrorKind::Traversal)),
                name => validate_name(name)
                    .map_err(|err| reject(path, OrdinaryPathErrorKind::InvalidName(err)))?,
            }
        }
        // Only the root component is reserved; `.hfdrive`'s collision key is
        // its own literal bytes (ASCII lowercase, pinned by test).
        let root = path.split('/').next().expect("nonempty path");
        if collision_key(root) == MANAGED_PREFIX.as_bytes() {
            return Err(reject(path, OrdinaryPathErrorKind::ReservedNamespace));
        }
        Ok(())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The final component: the file name, or the directory name for a
    /// directory path.
    pub fn name(&self) -> &str {
        self.0.rsplit('/').next().expect("nonempty path")
    }
    /// The parent directory path, or `None` at the bucket root.
    pub fn parent(&self) -> Option<OrdinaryPath> {
        self.0
            .rfind('/')
            .map(|at| OrdinaryPath(self.0[..at].to_owned()))
    }
    /// The exact child path `self/name`. `name` must be one portable final
    /// component; the joined path is then revalidated in full (including the
    /// key length bound). Errors carry the exact joined candidate.
    pub fn join(&self, name: &str) -> Result<OrdinaryPath, OrdinaryPathError> {
        let path = format!("{}/{name}", self.0);
        let error = match name {
            "" => Some(OrdinaryPathErrorKind::EmptyComponent),
            "." | ".." => Some(OrdinaryPathErrorKind::Traversal),
            _ => validate_name(name)
                .err()
                .map(OrdinaryPathErrorKind::InvalidName),
        };
        match error {
            Some(kind) => Err(OrdinaryPathError { path, kind }),
            None => Self::new(path),
        }
    }
}
impl fmt::Display for OrdinaryPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl FromStr for OrdinaryPath {
    type Err = OrdinaryPathError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}
impl<'de> Deserialize<'de> for OrdinaryPath {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// A relative payload reference can only select objects/<validated-upload-uuid>.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PayloadKey(UploadId);
impl PayloadKey {
    pub const fn new(upload_id: UploadId) -> Self {
        Self(upload_id)
    }
    pub const fn upload_id(self) -> UploadId {
        self.0
    }
    pub const fn immutable_key(self) -> ImmutableKey {
        ImmutableKey::Payload(self.0)
    }
}
impl fmt::Display for PayloadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "objects/{}", self.0)
    }
}
impl FromStr for PayloadKey {
    type Err = StorageValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let id = value
            .strip_prefix("objects/")
            .ok_or(StorageValueError::Key)?;
        Ok(Self(id.parse().map_err(|_| StorageValueError::Key)?))
    }
}
impl Serialize for PayloadKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for PayloadKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_id(deserializer)
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRef {
    pub key: PayloadKey,
    pub sha256: Sha256Digest,
    pub size: u64,
    pub xet_file_id: XetFileId,
}

/// Construct only after coherent capture and durable flush; never points at the user's mutable source.
#[derive(Debug, Clone)]
pub struct StableSnapshot {
    pub snapshot_id: SnapshotId,
    pub upload_id: UploadId,
    pub path: PathBuf,
    pub size: u64,
    pub sha256: Sha256Digest,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct ByteRange {
    start: u64,
    end_exclusive: u64,
}
impl ByteRange {
    pub fn new(
        start: u64,
        end_exclusive: u64,
        object_size: u64,
    ) -> Result<Self, StorageValueError> {
        let value = Self {
            start,
            end_exclusive,
        };
        value.validate_for(object_size)?;
        Ok(value)
    }
    pub fn validate_for(self, object_size: u64) -> Result<(), StorageValueError> {
        if self.start > self.end_exclusive || self.end_exclusive > object_size {
            return Err(StorageValueError::Range);
        }
        Ok(())
    }
    pub const fn start(self) -> u64 {
        self.start
    }
    pub const fn end_exclusive(self) -> u64 {
        self.end_exclusive
    }
    pub const fn len(self) -> u64 {
        self.end_exclusive - self.start
    }
    pub const fn is_empty(self) -> bool {
        self.start == self.end_exclusive
    }
    pub fn as_range(self) -> Range<u64> {
        self.start..self.end_exclusive
    }
}
