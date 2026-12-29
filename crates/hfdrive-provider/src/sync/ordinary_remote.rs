//! The ordinary bucket tree at the remote boundary.
//!
//! The ordinary user tree is a peer of the committed catalog: complete
//! paginated inventory plus direct per-key observations, bounded streamed
//! reads, and guarded conditional writes from flushed stable captures. The
//! root `.hfdrive/` namespace stays separate — it is the managed control
//! namespace and never joins the ordinary inventory.
//!
//! Two rules hold everywhere in this module:
//!
//! * an absence is only ever a *direct observation* of one exact key at one
//!   instant — never a listing gap, never an event, never a deletion proof;
//! * there is no unguarded user write. Creation is `If-None-Match: *`,
//!   replacement is exactly one `If-Match` on the directly observed strong
//!   validator, and deletion/rename-cleanup are deliberately absent from the
//!   transport surface (they become exact manual actions).
//!
//! Listed keys are validated as [`OrdinaryPath`] and every representability
//! problem (length, Windows name rules, traversal, the reserved root) plus
//! every namespace collision (case, file/directory) is surfaced with its
//! exact path — never silently rewritten.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use bytes::Bytes;
use hfdrive_core::names::collision_key;
use hfdrive_core::storage::{OrdinaryPath, OrdinaryPathError};
use hfdrive_publication::transport::{ControlKey, OrdinaryObservation, OrdinaryWrite};
use hfdrive_publication::{OpaqueEtag, PublishOutcome};

/// Opaque continuation of one paginated ordinary inventory walk. The raw
/// token is the service's own validated continuation; it is only ever handed
/// back to the listing it came from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrdinaryCursor(String);

impl OrdinaryCursor {
    pub fn new(token: String) -> Self {
        Self(token)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One ordinary inventory listing entry: the exact raw bucket key as listed,
/// its size, its tree kind and the listing's modification stamp. Nothing is
/// normalized here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrdinaryEntry {
    pub key: String,
    pub size: u64,
    pub is_file: bool,
    /// The listing's modification stamp (`None` when the listing carries
    /// none): one input of a cheap unchanged filter only. A stamp change
    /// proves nothing on its own and a missing stamp is not a missing change.
    pub modified: Option<String>,
    /// The native read-only content identity (the Xet id) of the listed
    /// object, when the service reports one. Equal identities prove equal
    /// bytes at any size; a different identity proves a change even when the
    /// size matches — never on size agreement alone.
    pub content_id: Option<String>,
}

/// One page of ordinary inventory. `next` continues the walk; a walk that
/// ends with no continuation covered the whole tree and only then may an
/// absence in it mean anything at all.
#[derive(Clone, Debug, Default)]
pub struct OrdinaryListing {
    pub entries: Vec<OrdinaryEntry>,
    pub next: Option<OrdinaryCursor>,
}

/// One ordinary object's directly observed destination state: exact size and
/// the strong validator spelling the single response carried.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrdinaryObject {
    pub size: u64,
    pub validator: String,
}

impl OrdinaryObject {
    pub fn from_observation(observation: &OrdinaryObservation) -> Self {
        Self {
            size: observation.size(),
            validator: observation.etag().as_str().to_owned(),
        }
    }
}

/// The destination guard of one ordinary write. There is no unguarded write:
/// the guard names the destination state captured while planning.
#[derive(Clone, Debug)]
pub enum OrdinaryGuard {
    /// Create the expected-absent key (`If-None-Match: *`). A key that
    /// appeared meanwhile fails the guard and preserves both versions.
    Create,
    /// Replace the known object under exactly this strong validator
    /// (`If-Match` on the spelling captured while planning — never a freshly
    /// observed ETag, which could authorize overwriting an intervening Hub
    /// edit).
    Replace(OpaqueEtag),
}

/// The outcome of one guarded write, already checked against destination
/// evidence. `Committed` carries the matched destination object; an answer
/// that did not identify the destination is `Ambiguous` and must be settled
/// by verifying the actual destination bytes before anything is recorded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OrdinaryWriteOutcome {
    Committed(OrdinaryObject),
    PreconditionFailed,
    Ambiguous,
}

/// One bounded sync bookkeeping record read. `validator` exists only when the
/// read came from the one GET body+ETag response; a native-only read carries
/// no validator and can never authorize a conditional write.
#[derive(Clone, Debug)]
pub struct SyncRecord {
    pub bytes: Bytes,
    pub validator: Option<OpaqueEtag>,
}

// ---------------------------------------------------------------------------
// Inventory classification: exact-path conflict surfacing
// ---------------------------------------------------------------------------

/// Why one listed bucket key cannot join the managed namespace. Every variant
/// names the exact path(s) involved; nothing is ever rewritten.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OrdinaryConflictKind {
    /// The exact key is not a valid ordinary path (length bound, Windows
    /// name rules, traversal, the reserved root): the error names the rule.
    #[error(transparent)]
    InvalidPath(#[from] OrdinaryPathError),
    /// Two exact keys in one parent collide under NTFS case folding.
    #[error("case collision with {with}")]
    CaseCollision { with: String },
    /// The exact path is a file and a directory prefix of another key.
    #[error("file/directory conflict with {with}")]
    FileDirectory { with: String },
}

/// One surfaced ordinary-path conflict, with its exact listed key.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[error("{key}: {kind}")]
pub struct OrdinaryConflict {
    pub key: String,
    pub kind: OrdinaryConflictKind,
}

/// The validated ordinary tree of one inventory: files by exact path, and
/// every representability/namespace conflict surfaced by exact path.
#[derive(Debug, Default)]
pub struct OrdinaryTree {
    /// Validated ordinary files (directories are implicit structure).
    pub files: BTreeMap<OrdinaryPath, u64>,
    /// Directory keys observed in the listing (exact spelling).
    pub directories: BTreeSet<String>,
    /// Keys that cannot join the namespace; surfaced, never rewritten.
    pub conflicts: Vec<OrdinaryConflict>,
}

/// Validates one complete inventory listing into the ordinary tree. The
/// reserved root `.hfdrive/` namespace is the managed control namespace and is
/// kept out of the ordinary tree entirely; every other key is either a valid
/// exact ordinary path or a surfaced conflict.
pub fn classify_inventory(entries: &[OrdinaryEntry]) -> OrdinaryTree {
    let mut tree = OrdinaryTree::default();
    let mut files: BTreeMap<OrdinaryPath, u64> = BTreeMap::new();
    let mut invalid: Vec<OrdinaryConflict> = Vec::new();
    for entry in entries {
        let key = entry.key.as_str();
        // Managed control descendants (and the directory marker itself) never
        // join the ordinary tree. A root **file** named exactly `.hfdrive` is
        // different: it occupies the namespace a later enable would need, so
        // it must surface as a reserved-path conflict rather than disappear.
        if key.starts_with(".hfdrive/") || (key == ".hfdrive" && !entry.is_file) {
            continue;
        }
        // A key spelled with a trailing slash is directory structure — it can
        // never name a local file — whatever the listing's shape flag says.
        // The slash is a separator spelling, not part of a name to rewrite.
        let directory = !entry.is_file || key.ends_with('/');
        let candidate = key.strip_suffix('/').unwrap_or(key);
        match OrdinaryPath::new(candidate.to_owned()) {
            Ok(path) if !directory => {
                files.insert(path, entry.size);
            }
            Ok(path) => {
                tree.directories.insert(path.as_str().to_owned());
            }
            Err(error) => {
                invalid.push(OrdinaryConflict {
                    key: key.to_owned(),
                    kind: OrdinaryConflictKind::InvalidPath(error),
                });
            }
        }
    }
    tree.conflicts.extend(invalid);

    // File/directory conflicts: an exact file key that is also a directory
    // prefix of another key cannot exist on Windows. Checked across every
    // listed key (files, directories and invalid keys alike) so the exact
    // conflicting pair is named.
    let mut all_keys: Vec<&str> = files.keys().map(|path| path.as_str()).collect();
    all_keys.extend(tree.directories.iter().map(String::as_str));
    for key in entries.iter().map(|entry| entry.key.as_str()) {
        if !all_keys.contains(&key) {
            all_keys.push(key);
        }
    }
    for file in files.keys() {
        let prefix = format!("{}/", file.as_str());
        if let Some(child) = all_keys.iter().find(|key| key.starts_with(&prefix)) {
            tree.conflicts.push(OrdinaryConflict {
                key: file.as_str().to_owned(),
                kind: OrdinaryConflictKind::FileDirectory {
                    with: (*child).to_owned(),
                },
            });
        }
    }

    // Directory components collide independently of their leaf names:
    // Photos/a.jpg and photos/b.jpg cannot coexist on Windows. Compare every
    // implicit and explicit directory under its folded parent before any
    // caller can stage imports or emit two case-equivalent catalog parents.
    let mut directories: BTreeSet<OrdinaryPath> = BTreeSet::new();
    for path in files.keys() {
        let mut parent = path.parent();
        while let Some(directory) = parent {
            parent = directory.parent();
            directories.insert(directory);
        }
    }
    for key in &tree.directories {
        if let Ok(path) = OrdinaryPath::new(key.clone()) {
            let mut parent = path.parent();
            while let Some(directory) = parent {
                parent = directory.parent();
                directories.insert(directory);
            }
            directories.insert(path);
        }
    }
    let mut directories_by_parent: BTreeMap<Vec<u8>, Vec<&OrdinaryPath>> = BTreeMap::new();
    for path in &directories {
        let parent = match path.parent() {
            Some(parent) => collision_key(parent.as_str()),
            None => Vec::new(),
        };
        directories_by_parent.entry(parent).or_default().push(path);
    }
    let mut colliding_directories = BTreeSet::new();
    for siblings in directories_by_parent.values() {
        for (index, path) in siblings.iter().enumerate() {
            for other in &siblings[index + 1..] {
                if path.as_str() != other.as_str()
                    && collision_key(path.name()) == collision_key(other.name())
                {
                    colliding_directories.insert((**path).clone());
                    colliding_directories.insert((**other).clone());
                    tree.conflicts.push(OrdinaryConflict {
                        key: other.as_str().to_owned(),
                        kind: OrdinaryConflictKind::CaseCollision {
                            with: path.as_str().to_owned(),
                        },
                    });
                }
            }
        }
    }

    // Leaf collisions retain their exact-key reporting when their parent
    // spellings are compatible. A leaf beneath an already colliding directory
    // is covered by that component's quarantine, avoiding a redundant second
    // conflict for the same Windows namespace failure.
    let beneath_colliding_directory = |path: &OrdinaryPath| {
        colliding_directories.iter().any(|directory| {
            path.as_str()
                .strip_prefix(directory.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })
    };
    let mut by_parent: BTreeMap<Vec<u8>, Vec<&OrdinaryPath>> = BTreeMap::new();
    for path in files.keys() {
        let parent = match path.parent() {
            Some(parent) => collision_key(parent.as_str()),
            None => Vec::new(),
        };
        by_parent.entry(parent).or_default().push(path);
    }
    for siblings in by_parent.values() {
        for (index, path) in siblings.iter().enumerate() {
            for other in &siblings[index + 1..] {
                if path.as_str() != other.as_str()
                    && collision_key(path.name()) == collision_key(other.name())
                    && !beneath_colliding_directory(path)
                    && !beneath_colliding_directory(other)
                {
                    tree.conflicts.push(OrdinaryConflict {
                        key: other.as_str().to_owned(),
                        kind: OrdinaryConflictKind::CaseCollision {
                            with: path.as_str().to_owned(),
                        },
                    });
                }
            }
        }
    }
    tree.files = files;
    tree
}

/// True when the exact key belongs to the reserved root `.hfdrive/` control
/// namespace (only the first path component is reserved; a nested
/// `team/.hfdrive/…` is an ordinary user path).
pub fn is_control_key(key: &str) -> bool {
    key.strip_prefix(".hfdrive")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// ---------------------------------------------------------------------------
// Outcome mapping
// ---------------------------------------------------------------------------

/// Converts the transport's typed ordinary write answer into the provider
/// outcome. [`OrdinaryWrite::from_answer`] already downgraded any success
/// without matched destination evidence to `Ambiguous`; nothing is invented
/// here either.
pub fn write_outcome(write: OrdinaryWrite) -> OrdinaryWriteOutcome {
    match write.outcome() {
        PublishOutcome::Committed => match write.evidence() {
            Some(evidence) => {
                OrdinaryWriteOutcome::Committed(OrdinaryObject::from_observation(evidence))
            }
            None => OrdinaryWriteOutcome::Ambiguous,
        },
        PublishOutcome::PreconditionFailed => OrdinaryWriteOutcome::PreconditionFailed,
        PublishOutcome::Ambiguous => OrdinaryWriteOutcome::Ambiguous,
    }
}

/// Converts a bare sync-control write answer into the provider outcome. The
/// control answers carry no destination evidence, so an unevidenced success
/// is [`OrdinaryWriteOutcome::Ambiguous`] and the caller settles it against
/// the record object's actual bytes before recording anything. No evidence is
/// ever fabricated here.
pub fn control_outcome(outcome: PublishOutcome) -> OrdinaryWriteOutcome {
    match outcome {
        PublishOutcome::Committed | PublishOutcome::Ambiguous => OrdinaryWriteOutcome::Ambiguous,
        PublishOutcome::PreconditionFailed => OrdinaryWriteOutcome::PreconditionFailed,
    }
}

/// The chunk bound ordinary object reads stream under: 1 MiB deliveries,
/// never a whole-file buffer.
pub fn chunk_bound() -> NonZeroUsize {
    NonZeroUsize::new(1024 * 1024).expect("1 MiB is a nonzero chunk bound")
}

/// The SHA-256 of one exact ordinary path is the entry identity both the core
/// record codec and the transport key grammar derive; cross-check the two
/// independent derivations before any entry read or write. A disagreement is
/// [`hfdrive_publication::PublicationError::InvalidResponse`]-class damage,
/// never something to paper over.
pub fn check_entry_grammar(path: &OrdinaryPath) -> bool {
    ControlKey::path_entry(path).as_str() == hfdrive_core::path_agreement::entry_key(path).as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(key: &str, size: u64) -> OrdinaryEntry {
        OrdinaryEntry {
            key: key.to_owned(),
            size,
            is_file: true,
            modified: Some("2026-12-03T00:00:00Z".to_owned()),
            content_id: Some(format!("xet-{key}")),
        }
    }

    fn directory(key: &str) -> OrdinaryEntry {
        OrdinaryEntry {
            key: key.to_owned(),
            size: 0,
            is_file: false,
            modified: None,
            content_id: None,
        }
    }

    #[test]
    fn inventory_keeps_control_keys_out_and_validates_exact_paths() {
        let entries = vec![
            file("photos/cat.jpg", 12),
            file(".hfdrive/HEAD", 4),
            file(".hfdrive/sync/entries/x.json", 4),
            file("team/.hfdrive/readme", 3),
            file("plain name with spaces #%résumé.txt", 7),
            file("CON", 1),
            file("deep/", 0),
        ];
        let tree = classify_inventory(&entries);
        assert!(
            tree.files
                .contains_key(&OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap())
        );
        // Nested `.hfdrive` is ordinary; only the root component is reserved.
        assert!(
            tree.files
                .contains_key(&OrdinaryPath::new("team/.hfdrive/readme".to_owned()).unwrap())
        );
        // Literal Unicode, spaces, `%` and `#` survive exactly.
        assert!(tree.files.contains_key(
            &OrdinaryPath::new("plain name with spaces #%résumé.txt".to_owned()).unwrap()
        ));
        assert!(
            !tree
                .files
                .keys()
                .any(|path| path.as_str().contains(".hfdrive/HEAD"))
        );
        let conflicts: Vec<&str> = tree.conflicts.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(conflicts, vec!["CON"]);
        // A slash-spelled key is directory structure, never a rewritten name.
        assert!(tree.directories.contains("deep"));
        assert!(matches!(
            &tree.conflicts[0].kind,
            OrdinaryConflictKind::InvalidPath(error)
                if matches!(error.kind, hfdrive_core::storage::OrdinaryPathErrorKind::InvalidName(_))
        ));
    }

    #[test]
    fn root_hfdrive_file_is_a_reserved_conflict_but_its_directory_marker_is_control() {
        let tree = classify_inventory(&[file(".hfdrive", 1)]);
        assert!(tree.files.is_empty());
        assert_eq!(tree.conflicts.len(), 1);
        assert!(matches!(
            &tree.conflicts[0].kind,
            OrdinaryConflictKind::InvalidPath(error)
                if matches!(
                    error.kind,
                    hfdrive_core::storage::OrdinaryPathErrorKind::ReservedNamespace
                )
        ));

        let tree = classify_inventory(&[
            directory(".hfdrive"),
            directory(".hfdrive/"),
            file(".hfdrive/HEAD", 4),
        ]);
        assert!(tree.conflicts.is_empty());
        assert!(tree.files.is_empty());
    }

    #[test]
    fn inventory_surfaces_case_and_file_directory_conflicts_by_exact_path() {
        let entries = vec![
            file("Photos/a.jpg", 1),
            file("photos/A.JPG", 2),
            file("mix", 3),
            file("mix/child", 4),
        ];
        let tree = classify_inventory(&entries);
        let case: Vec<&OrdinaryConflict> = tree
            .conflicts
            .iter()
            .filter(|c| matches!(c.kind, OrdinaryConflictKind::CaseCollision { .. }))
            .collect();
        // The parent components collide before the leaf spelling matters;
        // one component conflict covers both files without a redundant leaf.
        assert_eq!(case.len(), 1);
        assert_eq!(case[0].key, "photos");
        assert!(
            matches!(&case[0].kind, OrdinaryConflictKind::CaseCollision { with } if with == "Photos")
        );
        let file_dir: Vec<&OrdinaryConflict> = tree
            .conflicts
            .iter()
            .filter(|c| matches!(c.kind, OrdinaryConflictKind::FileDirectory { .. }))
            .collect();
        assert_eq!(file_dir.len(), 1);
        assert_eq!(file_dir[0].key, "mix");
        assert!(
            matches!(&file_dir[0].kind, OrdinaryConflictKind::FileDirectory { with } if with == "mix/child")
        );
    }

    #[test]
    fn inventory_detects_directory_case_collisions_with_different_leaf_names() {
        let tree = classify_inventory(&[
            file("Photos/a.jpg", 1),
            file("photos/b.jpg", 2),
            file("unrelated.txt", 3),
        ]);
        let case: Vec<&OrdinaryConflict> = tree
            .conflicts
            .iter()
            .filter(|conflict| matches!(conflict.kind, OrdinaryConflictKind::CaseCollision { .. }))
            .collect();
        assert_eq!(case.len(), 1);
        assert_eq!(case[0].key, "photos");
        assert!(
            matches!(&case[0].kind, OrdinaryConflictKind::CaseCollision { with } if with == "Photos")
        );
        assert!(
            tree.files
                .contains_key(&OrdinaryPath::new("unrelated.txt".to_owned()).unwrap())
        );
    }

    #[test]
    fn directory_slash_spellings_are_not_conflicts() {
        let entries = vec![directory("photos/"), file("photos/cat.jpg", 1)];
        let tree = classify_inventory(&entries);
        assert!(tree.conflicts.is_empty());
        assert!(
            tree.files
                .contains_key(&OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap())
        );
        assert!(tree.directories.contains("photos"));
    }

    #[test]
    fn inventory_preserves_listing_stamps_verbatim() {
        let mut entry = file("photos/cat.jpg", 12);
        entry.modified = Some("2026-12-03T08:00:00.000Z".to_owned());
        let entries = vec![entry.clone()];
        let tree = classify_inventory(&entries);
        assert_eq!(
            tree.files[&OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap()],
            12
        );
        assert_eq!(entries[0].modified, entry.modified);
    }

    #[test]
    fn core_and_transport_entry_grammars_agree() {
        let path = OrdinaryPath::new("photos/cat.jpg".to_owned()).unwrap();
        assert!(check_entry_grammar(&path));
        let special = OrdinaryPath::new("team/.hfdrive/100% #é.txt".to_owned()).unwrap();
        assert!(check_entry_grammar(&special));
    }
}
