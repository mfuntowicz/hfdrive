//! The bounded per-path agreement record shared between devices, and the
//! entry-key builder that binds a record to its exact ordinary path.
//!
//! Every exact ordinary path has at most one agreement record, stored at
//! `.hfdrive/sync/entries/<sha256(exact path UTF-8)>.json`. The record repeats
//! the exact original [`OrdinaryPath`] and the stable owner/bucket/workspace/
//! root binding, so a reader can verify key, path and binding agreement before
//! trusting its contents. It carries the shared last-agreed state (the
//! ordinary object's size/SHA-256/validator together with the catalog
//! item/version/revision) and, while something has not settled yet, the
//! optional pending transition: its durable operation identity (reused after
//! an interruption), its kind and desired state, the candidate/destination
//! evidence used to settle unknown results, and the exact manual action the
//! user must complete when the service cannot finish the transition.
//!
//! The agreed state distinguishes the two absent-looking outcomes a fresh
//! device must never confuse: [`AgreedState::Deleted`] means both sides last
//! agreed the path is gone on the Hub, while a path that was never uploaded
//! simply has no record at all.
//!
//! Records are bounded canonical HF Drive JSON (the [`crate::format`]
//! canonical codec): decoding rejects noncanonical bytes, foreign format
//! identities, unknown or missing members and every out-of-range value, and
//! re-encoding a decoded record reproduces the exact bytes.

use crate::format::{self, FormatError, Value};
use crate::ids::{ItemId, OperationId, UploadId, VersionId, WorkspaceId};
use crate::storage::{
    BucketId, OrdinaryPath, OrdinaryPathError, OwnerId, RelativeKey, RemotePrefix, Sha256Digest,
};
use std::fmt;

/// The encoded size bound of one agreement record.
pub const MAX_AGREEMENT_BYTES: usize = 16 * 1024;
/// The bound on a stored strong validator spelling.
pub const MAX_VALIDATOR_BYTES: usize = 256;
/// The bound on the exact manual action text.
pub const MAX_MANUAL_ACTION_BYTES: usize = 512;

/// The entry-key namespace below the managed prefix.
const ENTRY_PREFIX: &str = "sync/entries/";

/// Why an agreement record or one of its claims was rejected. Every variant
/// names the exact disagreement; the record is never repaired or rewritten.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum AgreementError {
    /// The bytes are not canonical HF Drive JSON, or the record carries a
    /// foreign format identity, member set, shape, identifier or bound.
    #[error(transparent)]
    Record(#[from] FormatError),
    /// An ordinary path carried by the record is not a valid exact path.
    #[error(transparent)]
    Path(#[from] OrdinaryPathError),
    /// The record does not hash to the entry key it is checked against.
    #[error("agreement record for {path:?} does not belong to entry key {key}")]
    EntryKeyMismatch { path: String, key: String },
    /// The record's stable binding differs from the expected binding.
    #[error("agreement record binding does not match the expected workspace binding")]
    BindingMismatch,
}

fn shape() -> AgreementError {
    AgreementError::Record(FormatError::InvalidShape)
}

/// The stable identity one agreement record is scoped to: the exact owner,
/// bucket, workspace and catalog root. Mutable display names never appear.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AgreementBinding {
    pub owner_id: OwnerId,
    pub bucket_id: BucketId,
    pub workspace_id: WorkspaceId,
    /// The catalog root item of the workspace tree.
    pub root_id: ItemId,
}

/// The last content both sides agreed on at the exact path: the ordinary
/// object's exact byte identity and strong validator, and the catalog item,
/// content version and revision carrying the same bytes.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AgreedContent {
    pub size: u64,
    pub sha256: Sha256Digest,
    pub validator: String,
    pub item_id: ItemId,
    pub version_id: VersionId,
    pub revision: OperationId,
}

/// The settled agreed deletion of the exact path: the catalog tombstone and
/// the operation that settled it.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct AgreedDeletion {
    pub item_id: ItemId,
    pub revision: OperationId,
}

/// The shared last-agreed state of the exact path.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum AgreedState {
    /// Both sides agree the ordinary object exists with exactly this content
    /// and catalog identity.
    Present(AgreedContent),
    /// Both sides last agreed the path is deleted. A record in this state is
    /// what distinguishes an agreed Hub deletion from a path that was never
    /// uploaded: a never-uploaded path has no record at all.
    Deleted(AgreedDeletion),
}

/// The staged candidate of a pending transition: the exact bytes it intends at
/// its destination, and the reserved upload carrying them when they were
/// staged (the durable staging pointer an interrupted run resumes from).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct CandidateEvidence {
    pub size: u64,
    pub sha256: Sha256Digest,
    pub upload_id: Option<UploadId>,
}

/// What the destination ordinary key last held: exact bytes and the strong
/// validator they were observed with. Together with the candidate this is what
/// lets an unknown write result settle by verifying the actual destination
/// bytes instead of replaying a write blindly.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct DestinationEvidence {
    pub size: u64,
    pub sha256: Sha256Digest,
    pub validator: String,
}

/// The candidate/destination evidence of one pending transition.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TransitionEvidence {
    pub candidate: Option<CandidateEvidence>,
    pub destination: Option<DestinationEvidence>,
}

/// The transition states one pending transition can be in: adopt, publish,
/// delete, rename cleanup and restore.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum TransitionKind {
    /// Adopt an already-existing ordinary object into the managed catalog.
    Adopt,
    /// Publish new content at the ordinary key.
    Publish,
    /// Delete the ordinary object and its catalog presence.
    Delete,
    /// Remove the superseded old name of a rename whose content is already
    /// safe at its destination.
    RenameCleanup,
    /// Restore retained historical content at the ordinary key.
    Restore,
}

impl fmt::Display for TransitionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Adopt => "adopt",
            Self::Publish => "publish",
            Self::Delete => "delete",
            Self::RenameCleanup => "rename_cleanup",
            Self::Restore => "restore",
        })
    }
}

/// The settled state one pending transition drives the exact path toward.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum DesiredState {
    /// The path settles with exactly this content.
    Content { size: u64, sha256: Sha256Digest },
    /// The path settles deleted.
    Deleted,
    /// The path settles as the superseded old name of a rename whose content
    /// is already safe at `destination`: the old ordinary object must be
    /// removed, by the service when it can be guarded, otherwise manually.
    RenameCleanup { destination: OrdinaryPath },
}

/// The exact catalog mutation a content transition intends. This shared
/// evidence lets any device recognize that mutation after its HEAD commits;
/// equal bytes under another item, version or operation are not settlement
/// proof. It is optional so records written before this evidence was shared
/// remain valid and byte-stable.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TransitionIntent {
    pub item_id: ItemId,
    pub version_id: VersionId,
    pub catalog_operation: OperationId,
}

/// One unfinished per-path transition. It is recorded before its effects and
/// settles into a new agreed state; an interrupted transition resumes under
/// the same [`PendingTransition::operation_id`], never a freshly minted one.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PendingTransition {
    /// The durable operation identity, reused across interruptions.
    pub operation_id: OperationId,
    pub kind: TransitionKind,
    pub desired: DesiredState,
    pub evidence: TransitionEvidence,
    /// The exact intended catalog mutation, when the writer recorded it.
    pub intent: Option<TransitionIntent>,
    /// The exact manual action the user must complete when the service cannot
    /// finish the transition (an unguarded delete or rename cleanup). The
    /// transition stays pending, and its path never reports up to date, until
    /// it is done. Automatic content transitions never carry one.
    pub manual_action: Option<String>,
}

/// One per-path agreement record. The revision is the shared CAS token: it
/// starts at 1 and every settled change advances it. A writer bases its record
/// on the revision it read; CAS updates reject stale revisions and any
/// path/binding disagreement.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PathAgreement {
    /// The agreement record schema (the managed format schema, pinned by the
    /// codec: no record can carry a foreign format identity).
    pub schema_version: u32,
    /// The shared record revision, `>= 1`; `0` is reserved for "no record".
    pub revision: u64,
    pub binding: AgreementBinding,
    /// The exact ordinary path this record agrees about.
    pub path: OrdinaryPath,
    /// The shared last-agreed state.
    pub agreed: AgreedState,
    /// The unfinished transition, if any.
    pub pending: Option<PendingTransition>,
}

/// The SHA-256 of the exact ordinary path's UTF-8 bytes: the identity an entry
/// key and a local mirror row are built from. The exact spelling is hashed —
/// nothing is normalized, case-folded or re-cased.
pub fn path_hash(path: &OrdinaryPath) -> Sha256Digest {
    Sha256Digest::of(path.as_str().as_bytes())
}

/// The exact remote record key of one path agreement, built from the exact
/// path alone: `.hfdrive/sync/entries/<sha256(exact path UTF-8)>.json`.
pub fn entry_key(path: &OrdinaryPath) -> RelativeKey {
    RemotePrefix::workspace()
        .key(&format!("{ENTRY_PREFIX}{}.json", path_hash(path)))
        .expect("a sync entry name is always a valid key suffix")
}

impl PathAgreement {
    /// The exact entry key this record belongs to.
    pub fn entry_key(&self) -> RelativeKey {
        entry_key(&self.path)
    }

    /// Verifies the record hashes to the entry key it is read from or written
    /// to. A record whose exact path does not produce `key` is never trusted.
    pub fn check_entry_key(&self, key: &str) -> Result<(), AgreementError> {
        if self.entry_key().as_str() == key {
            Ok(())
        } else {
            Err(AgreementError::EntryKeyMismatch {
                path: self.path.to_string(),
                key: key.to_owned(),
            })
        }
    }

    /// Verifies the record repeats the stable workspace binding exactly.
    pub fn check_binding(&self, expected: &AgreementBinding) -> Result<(), AgreementError> {
        if &self.binding == expected {
            Ok(())
        } else {
            Err(AgreementError::BindingMismatch)
        }
    }

    /// Verifies key, path and binding agreement in one call.
    pub fn check_key_and_binding(
        &self,
        key: &str,
        expected: &AgreementBinding,
    ) -> Result<(), AgreementError> {
        self.check_entry_key(key)?;
        self.check_binding(expected)
    }

    /// Validates every identifier, content claim, bound and the exact path,
    /// including the kind/desired agreement of a pending transition.
    pub fn validate(&self) -> Result<(), AgreementError> {
        format::check_format_identity(format::FORMAT_NAME, self.schema_version)?;
        if self.revision == 0 {
            return Err(shape());
        }
        match &self.agreed {
            AgreedState::Present(content) => validate_validator(&content.validator)?,
            AgreedState::Deleted(_) => {}
        }
        if let Some(pending) = &self.pending {
            match (&pending.kind, &pending.desired) {
                (
                    TransitionKind::Adopt | TransitionKind::Publish | TransitionKind::Restore,
                    DesiredState::Content { .. },
                )
                | (TransitionKind::Delete, DesiredState::Deleted) => {}
                (TransitionKind::RenameCleanup, DesiredState::RenameCleanup { destination }) => {
                    if destination == &self.path {
                        return Err(shape());
                    }
                }
                _ => return Err(shape()),
            }
            if let (DesiredState::Content { size, sha256 }, Some(candidate)) =
                (&pending.desired, &pending.evidence.candidate)
            {
                if candidate.size != *size || candidate.sha256 != *sha256 {
                    return Err(shape());
                }
            }
            if pending.intent.is_some()
                && !matches!(
                    pending.kind,
                    TransitionKind::Adopt | TransitionKind::Publish | TransitionKind::Restore
                )
            {
                return Err(shape());
            }
            if pending.kind == TransitionKind::Adopt
                && pending
                    .intent
                    .as_ref()
                    .is_some_and(|intent| intent.catalog_operation != pending.operation_id)
            {
                return Err(shape());
            }
            if matches!(&pending.desired, DesiredState::Content { .. })
                && pending.manual_action.is_some()
            {
                return Err(shape());
            }
            if let Some(action) = &pending.manual_action {
                validate_text(action, MAX_MANUAL_ACTION_BYTES)?;
            }
            if let Some(destination) = &pending.evidence.destination {
                validate_validator(&destination.validator)?;
            }
        }
        Ok(())
    }
}

/// RFC 9110 strong opaque-tag: exactly one quoted tag containing only
/// `etagc = %x21 / %x23-7E / obs-text`. Wildcards, lists, weak tags,
/// unquoted values and control octets are not conditional-write evidence.
pub fn is_strong_validator(value: &str) -> bool {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return false;
    };
    inner
        .bytes()
        .all(|byte| byte == 0x21 || (0x23..=0x7E).contains(&byte) || byte >= 0x80)
}

fn validate_validator(value: &str) -> Result<(), AgreementError> {
    validate_text(value, MAX_VALIDATOR_BYTES)?;
    if !is_strong_validator(value) {
        return Err(shape());
    }
    Ok(())
}

fn validate_text(value: &str, max: usize) -> Result<(), AgreementError> {
    if value.is_empty() || value.len() > max || value.chars().any(char::is_control) {
        return Err(shape());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Canonical JSON codec
// ---------------------------------------------------------------------------

fn as_object(value: Value) -> Result<Vec<(String, Value)>, FormatError> {
    match value {
        Value::Object(members) => Ok(members),
        _ => Err(FormatError::NotAnObject),
    }
}

struct Members {
    members: Vec<(String, Value)>,
}

impl Members {
    fn new(members: Vec<(String, Value)>) -> Self {
        Self { members }
    }
    fn take(&mut self, name: &str) -> Result<Value, FormatError> {
        let at = self
            .members
            .iter()
            .position(|(key, _)| key == name)
            .ok_or(FormatError::MemberError)?;
        Ok(self.members.remove(at).1)
    }
    fn take_optional(&mut self, name: &str) -> Option<Value> {
        let at = self.members.iter().position(|(key, _)| key == name)?;
        Some(self.members.remove(at).1)
    }
    fn finish(self) -> Result<(), AgreementError> {
        if self.members.is_empty() {
            Ok(())
        } else {
            Err(FormatError::MemberError.into())
        }
    }
}

fn as_str(value: Value) -> Result<String, FormatError> {
    match value {
        Value::Str(text) => Ok(text),
        _ => Err(FormatError::InvalidShape),
    }
}

fn as_u64(value: Value) -> Result<u64, FormatError> {
    match value {
        Value::U64(n) => Ok(n),
        _ => Err(FormatError::InvalidShape),
    }
}

fn as_u32(value: Value) -> Result<u32, FormatError> {
    u32::try_from(as_u64(value)?).map_err(|_| FormatError::InvalidShape)
}

fn id_from_value<T>(value: Value) -> Result<T, AgreementError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    let text = as_str(value)?;
    text.parse().map_err(|_| FormatError::InvalidId.into())
}

fn id_into_value<T: fmt::Display>(id: &T) -> Value {
    Value::Str(id.to_string())
}

fn digest_from_value(value: Value) -> Result<Sha256Digest, AgreementError> {
    let text = as_str(value)?;
    text.parse().map_err(|_| FormatError::InvalidDigest.into())
}

fn nullable_id<T: fmt::Display>(id: &Option<T>) -> Value {
    match id {
        Some(id) => id_into_value(id),
        None => Value::Null,
    }
}

fn optional_id<T>(value: Value) -> Result<Option<T>, AgreementError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    match value {
        Value::Null => Ok(None),
        other => Ok(Some(id_from_value(other)?)),
    }
}

fn optional_text(value: Value) -> Result<Option<String>, AgreementError> {
    match value {
        Value::Null => Ok(None),
        other => Ok(Some(as_str(other)?)),
    }
}

fn optional_object(value: Value) -> Result<Option<Vec<(String, Value)>>, AgreementError> {
    match value {
        Value::Null => Ok(None),
        other => Ok(Some(as_object(other)?)),
    }
}

fn agreed_members(agreed: &AgreedState) -> Value {
    let mut members = match agreed {
        AgreedState::Present(content) => vec![
            ("item_id".to_owned(), id_into_value(&content.item_id)),
            ("revision".to_owned(), id_into_value(&content.revision)),
            ("sha256".to_owned(), Value::Str(content.sha256.to_string())),
            ("size".to_owned(), Value::U64(content.size)),
            ("state".to_owned(), Value::Str("present".to_owned())),
            (
                "validator".to_owned(),
                Value::Str(content.validator.clone()),
            ),
            ("version_id".to_owned(), id_into_value(&content.version_id)),
        ],
        AgreedState::Deleted(deletion) => vec![
            ("item_id".to_owned(), id_into_value(&deletion.item_id)),
            ("revision".to_owned(), id_into_value(&deletion.revision)),
            ("state".to_owned(), Value::Str("deleted".to_owned())),
        ],
    };
    members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Value::Object(members)
}

fn agreed_from_members(members: Vec<(String, Value)>) -> Result<AgreedState, AgreementError> {
    let mut members = Members::new(members);
    let agreed = match as_str(members.take("state")?)?.as_str() {
        "present" => AgreedState::Present(AgreedContent {
            size: as_u64(members.take("size")?)?,
            sha256: digest_from_value(members.take("sha256")?)?,
            validator: as_str(members.take("validator")?)?,
            item_id: id_from_value(members.take("item_id")?)?,
            version_id: id_from_value(members.take("version_id")?)?,
            revision: id_from_value(members.take("revision")?)?,
        }),
        "deleted" => AgreedState::Deleted(AgreedDeletion {
            item_id: id_from_value(members.take("item_id")?)?,
            revision: id_from_value(members.take("revision")?)?,
        }),
        _ => return Err(shape()),
    };
    members.finish()?;
    Ok(agreed)
}

fn desired_members(desired: &DesiredState) -> Value {
    let mut members = match desired {
        DesiredState::Content { size, sha256 } => vec![
            ("sha256".to_owned(), Value::Str(sha256.to_string())),
            ("size".to_owned(), Value::U64(*size)),
            ("state".to_owned(), Value::Str("content".to_owned())),
        ],
        DesiredState::Deleted => vec![("state".to_owned(), Value::Str("deleted".to_owned()))],
        DesiredState::RenameCleanup { destination } => vec![
            (
                "destination".to_owned(),
                Value::Str(destination.to_string()),
            ),
            ("state".to_owned(), Value::Str("rename_cleanup".to_owned())),
        ],
    };
    members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Value::Object(members)
}

fn desired_from_members(members: Vec<(String, Value)>) -> Result<DesiredState, AgreementError> {
    let mut members = Members::new(members);
    let desired = match as_str(members.take("state")?)?.as_str() {
        "content" => DesiredState::Content {
            size: as_u64(members.take("size")?)?,
            sha256: digest_from_value(members.take("sha256")?)?,
        },
        "deleted" => DesiredState::Deleted,
        "rename_cleanup" => DesiredState::RenameCleanup {
            destination: OrdinaryPath::new(as_str(members.take("destination")?)?)?,
        },
        _ => return Err(shape()),
    };
    members.finish()?;
    Ok(desired)
}

fn evidence_members(evidence: &TransitionEvidence) -> Value {
    let candidate = evidence.candidate.as_ref().map(|candidate| {
        let mut members = vec![
            (
                "sha256".to_owned(),
                Value::Str(candidate.sha256.to_string()),
            ),
            ("size".to_owned(), Value::U64(candidate.size)),
            ("upload_id".to_owned(), nullable_id(&candidate.upload_id)),
        ];
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Value::Object(members)
    });
    let destination = evidence.destination.as_ref().map(|destination| {
        let mut members = vec![
            (
                "sha256".to_owned(),
                Value::Str(destination.sha256.to_string()),
            ),
            ("size".to_owned(), Value::U64(destination.size)),
            (
                "validator".to_owned(),
                Value::Str(destination.validator.clone()),
            ),
        ];
        members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Value::Object(members)
    });
    Value::Object(vec![
        ("candidate".to_owned(), candidate.unwrap_or(Value::Null)),
        ("destination".to_owned(), destination.unwrap_or(Value::Null)),
    ])
}

fn evidence_from_members(
    members: Vec<(String, Value)>,
) -> Result<TransitionEvidence, AgreementError> {
    let mut members = Members::new(members);
    let candidate = match optional_object(members.take("candidate")?)? {
        None => None,
        Some(values) => {
            let mut candidate = Members::new(values);
            let evidence = CandidateEvidence {
                size: as_u64(candidate.take("size")?)?,
                sha256: digest_from_value(candidate.take("sha256")?)?,
                upload_id: optional_id(candidate.take("upload_id")?)?,
            };
            candidate.finish()?;
            Some(evidence)
        }
    };
    let destination = match optional_object(members.take("destination")?)? {
        None => None,
        Some(values) => {
            let mut destination = Members::new(values);
            let evidence = DestinationEvidence {
                size: as_u64(destination.take("size")?)?,
                sha256: digest_from_value(destination.take("sha256")?)?,
                validator: as_str(destination.take("validator")?)?,
            };
            destination.finish()?;
            Some(evidence)
        }
    };
    members.finish()?;
    Ok(TransitionEvidence {
        candidate,
        destination,
    })
}

fn intent_members(intent: &TransitionIntent) -> Value {
    let mut members = vec![
        (
            "catalog_operation".to_owned(),
            id_into_value(&intent.catalog_operation),
        ),
        ("item_id".to_owned(), id_into_value(&intent.item_id)),
        ("version_id".to_owned(), id_into_value(&intent.version_id)),
    ];
    members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Value::Object(members)
}

fn intent_from_members(members: Vec<(String, Value)>) -> Result<TransitionIntent, AgreementError> {
    let mut members = Members::new(members);
    let intent = TransitionIntent {
        item_id: id_from_value(members.take("item_id")?)?,
        version_id: id_from_value(members.take("version_id")?)?,
        catalog_operation: id_from_value(members.take("catalog_operation")?)?,
    };
    members.finish()?;
    Ok(intent)
}

fn pending_members(pending: &PendingTransition) -> Value {
    let mut members = vec![
        ("desired".to_owned(), desired_members(&pending.desired)),
        ("evidence".to_owned(), evidence_members(&pending.evidence)),
        ("kind".to_owned(), Value::Str(pending.kind.to_string())),
        (
            "manual_action".to_owned(),
            match &pending.manual_action {
                Some(action) => Value::Str(action.clone()),
                None => Value::Null,
            },
        ),
        (
            "operation_id".to_owned(),
            id_into_value(&pending.operation_id),
        ),
    ];
    if let Some(intent) = &pending.intent {
        members.push(("intent".to_owned(), intent_members(intent)));
    }
    members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Value::Object(members)
}

fn pending_from_members(
    members: Vec<(String, Value)>,
) -> Result<PendingTransition, AgreementError> {
    let mut members = Members::new(members);
    let pending = PendingTransition {
        operation_id: id_from_value(members.take("operation_id")?)?,
        kind: match as_str(members.take("kind")?)?.as_str() {
            "adopt" => TransitionKind::Adopt,
            "publish" => TransitionKind::Publish,
            "delete" => TransitionKind::Delete,
            "rename_cleanup" => TransitionKind::RenameCleanup,
            "restore" => TransitionKind::Restore,
            _ => return Err(shape()),
        },
        desired: desired_from_members(as_object(members.take("desired")?)?)?,
        evidence: evidence_from_members(as_object(members.take("evidence")?)?)?,
        intent: members
            .take_optional("intent")
            .map(|value| intent_from_members(as_object(value)?))
            .transpose()?,
        manual_action: optional_text(members.take("manual_action")?)?,
    };
    members.finish()?;
    Ok(pending)
}

fn binding_members(binding: &AgreementBinding) -> Value {
    Value::Object(vec![
        ("bucket_id".to_owned(), id_into_value(&binding.bucket_id)),
        ("owner_id".to_owned(), id_into_value(&binding.owner_id)),
        ("root_id".to_owned(), id_into_value(&binding.root_id)),
        (
            "workspace_id".to_owned(),
            id_into_value(&binding.workspace_id),
        ),
    ])
}

fn binding_from_members(members: Vec<(String, Value)>) -> Result<AgreementBinding, AgreementError> {
    let mut members = Members::new(members);
    let binding = AgreementBinding {
        owner_id: id_from_value(members.take("owner_id")?)?,
        bucket_id: id_from_value(members.take("bucket_id")?)?,
        workspace_id: id_from_value(members.take("workspace_id")?)?,
        root_id: id_from_value(members.take("root_id")?)?,
    };
    members.finish()?;
    Ok(binding)
}

/// Serializes one agreement record to bounded canonical bytes.
pub fn to_bytes(record: &PathAgreement) -> Result<Vec<u8>, AgreementError> {
    record.validate()?;
    let mut members = vec![
        ("agreed".to_owned(), agreed_members(&record.agreed)),
        ("binding".to_owned(), binding_members(&record.binding)),
        (
            "format".to_owned(),
            Value::Str(format::FORMAT_NAME.to_owned()),
        ),
        ("path".to_owned(), Value::Str(record.path.to_string())),
        (
            "pending".to_owned(),
            match &record.pending {
                Some(pending) => pending_members(pending),
                None => Value::Null,
            },
        ),
        ("revision".to_owned(), Value::U64(record.revision)),
        (
            "schema_version".to_owned(),
            Value::U64(u64::from(record.schema_version)),
        ),
    ];
    members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let bytes = format::encode_object(&members)?;
    if bytes.len() > MAX_AGREEMENT_BYTES {
        return Err(FormatError::TooLarge.into());
    }
    Ok(bytes)
}

/// Parses and validates one agreement record from bounded canonical bytes.
/// Noncanonical bytes, foreign records, unknown or missing members and every
/// out-of-range value are rejected; nothing is repaired or defaulted.
pub fn from_bytes(bytes: &[u8]) -> Result<PathAgreement, AgreementError> {
    if bytes.len() > MAX_AGREEMENT_BYTES {
        return Err(FormatError::TooLarge.into());
    }
    let mut members = Members::new(as_object(format::decode_value(bytes)?)?);
    let schema_version = as_u32(members.take("schema_version")?)?;
    format::check_format_identity(&as_str(members.take("format")?)?, schema_version)?;
    let record = PathAgreement {
        schema_version,
        revision: as_u64(members.take("revision")?)?,
        binding: binding_from_members(as_object(members.take("binding")?)?)?,
        path: OrdinaryPath::new(as_str(members.take("path")?)?)?,
        agreed: agreed_from_members(as_object(members.take("agreed")?)?)?,
        pending: match optional_object(members.take("pending")?)? {
            Some(values) => Some(pending_from_members(values)?),
            None => None,
        },
    };
    members.finish()?;
    record.validate()?;
    Ok(record)
}
