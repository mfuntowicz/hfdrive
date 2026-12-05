//! Behavior pins for the fixed managed prefixes (`.hfdrive` workspace and
//! `.hfdrive/probes/<uuid>` probe runs), the reserved root namespace and the
//! ordinary bucket path grammar.

use hfdrive_core::names::NameError;
use hfdrive_core::{
    ids::{CommitId, UploadId, VersionId},
    names,
    storage::{
        ByteRange, ImmutableKey, MANAGED_PREFIX, OrdinaryPath, OrdinaryPathErrorKind, PayloadKey,
        RelativeKey, RemotePrefix, Sha256Digest, StorageValueError, XetFileId,
    },
};
use uuid::Uuid;

#[test]
fn remote_references_cannot_escape_or_smuggle_a_url() {
    for value in [
        "/objects/a",
        "../objects/a",
        "a/../b",
        "a/./b",
        "a//b",
        "a/",
        "a\\b",
        "a%2fb",
        "a?b",
        "a#b",
        "https://hf.co/a",
        "a\0b",
    ] {
        assert!(value.parse::<RelativeKey>().is_err(), "accepted {value:?}");
    }
    let id = UploadId::new();
    let payload = PayloadKey::new(id);
    assert_eq!(payload.to_string().parse::<PayloadKey>().unwrap(), payload);
    for value in [
        format!("versions/{id}.json"),
        format!("objects/{id}/extra"),
        format!("objects/../{id}"),
        format!("https://hf.co/objects/{id}"),
    ] {
        assert!(value.parse::<PayloadKey>().is_err());
    }
    let uppercase = "A".repeat(64);
    assert!(uppercase.parse::<Sha256Digest>().is_err());
    assert!(uppercase.parse::<XetFileId>().is_err());
}

#[test]
fn managed_keys_live_under_the_fixed_workspace_prefix() {
    assert_eq!(MANAGED_PREFIX, ".hfdrive");
    // The reserved root name compares by collision key as its literal bytes.
    assert_eq!(
        names::collision_key(MANAGED_PREFIX),
        MANAGED_PREFIX.as_bytes()
    );

    let workspace = RemotePrefix::workspace();
    assert_eq!(workspace.as_str(), ".hfdrive");
    assert_eq!(
        workspace.to_string().parse::<RemotePrefix>().unwrap(),
        workspace
    );
    assert_eq!(workspace.head_key().as_str(), ".hfdrive/HEAD");

    // Relative immutable references keep their spelling; only the full key
    // gains the workspace prefix.
    let upload = UploadId::new();
    let version = VersionId::new();
    let commit = CommitId::new();
    let digest = Sha256Digest::of(b"page");
    let suffixes = [
        (ImmutableKey::Payload(upload), format!("objects/{upload}")),
        (
            ImmutableKey::Version(version),
            format!("versions/{version}.json"),
        ),
        (
            ImmutableKey::Catalog(digest),
            format!("catalog/{digest}.json"),
        ),
        (
            ImmutableKey::Commit(commit),
            format!("commits/{commit}.json"),
        ),
    ];
    for (suffix, relative) in suffixes {
        assert_eq!(suffix.to_string(), relative);
        let key = workspace.immutable_key(suffix);
        assert_eq!(key.as_str(), format!(".hfdrive/{relative}"));
        assert!(key.as_str().starts_with(".hfdrive/"));
    }
    assert_eq!(
        workspace.key("sync/bindings.json").unwrap().as_str(),
        ".hfdrive/sync/bindings.json",
    );
    assert_eq!(
        workspace.key(&"a".repeat(1015)).unwrap().as_str().len(),
        1024
    );
    assert!(workspace.key(&"a".repeat(1016)).is_err());
    assert!(workspace.key(&"a".repeat(1024)).is_err());
}

#[test]
fn probe_runs_own_the_only_other_managed_prefix() {
    let run = Uuid::from_bytes([7; 16]);
    let probe = RemotePrefix::probe(run).unwrap();
    assert_eq!(probe.as_str(), format!(".hfdrive/probes/{run}"));
    assert_eq!(probe.to_string().parse::<RemotePrefix>().unwrap(), probe);
    assert_eq!(
        probe.head_key().as_str(),
        format!(".hfdrive/probes/{run}/HEAD")
    );
    let upload = UploadId::new();
    assert_eq!(
        probe.immutable_key(ImmutableKey::Payload(upload)).as_str(),
        format!(".hfdrive/probes/{run}/objects/{upload}"),
    );
    assert_eq!(
        probe.key("record.bin").unwrap().as_str(),
        format!(".hfdrive/probes/{run}/record.bin")
    );
    for suffix in ["", "a/../b", "a//b", "a#b", "a%b"] {
        assert!(probe.key(suffix).is_err(), "accepted suffix {suffix:?}");
    }
    assert_eq!(
        RemotePrefix::probe(Uuid::nil()),
        Err(StorageValueError::Prefix)
    );
}

#[test]
fn only_owned_prefix_spellings_are_valid() {
    let run = Uuid::from_bytes([0xab; 16]);
    let uppercase = run.to_string().to_uppercase();
    let rejected = [
        String::new(),
        "hfdrive".to_owned(),
        "hfdrive/demo".to_owned(),
        "hfdrive-probe".to_owned(),
        format!("hfdrive-probe/{run}"),
        format!("hfdrive-probe/{run}/x"),
        "a".to_owned(),
        "a/b".to_owned(),
        // Probe spellings that are not one non-nil canonical lowercase run id.
        ".hfdrive/x".to_owned(),
        ".hfdrive/probes".to_owned(),
        ".hfdrive/probes/".to_owned(),
        ".hfdrive/probes/not-a-uuid".to_owned(),
        format!(".hfdrive/probes/{uppercase}"),
        format!(".hfdrive/probes/{}", Uuid::nil()),
        format!(".hfdrive/probes/{}", run.simple()),
        format!(".hfdrive/probes/{run}/extra"),
    ];
    for value in rejected {
        assert_eq!(
            value.parse::<RemotePrefix>(),
            Err(StorageValueError::Prefix),
            "accepted {value:?}"
        );
        let quoted = format!("\"{value}\"");
        assert!(
            serde_json::from_str::<RemotePrefix>(&quoted).is_err(),
            "deserialized {value:?}",
        );
    }
}

#[test]
fn prefix_overlap_covers_workspace_and_probe_namespaces() {
    let workspace = RemotePrefix::workspace();
    let run_a = RemotePrefix::probe(Uuid::from_bytes([1; 16])).unwrap();
    let run_b = RemotePrefix::probe(Uuid::from_bytes([2; 16])).unwrap();
    assert!(workspace.overlaps(&workspace));
    assert!(workspace.overlaps(&run_a));
    assert!(run_a.overlaps(&workspace));
    assert!(run_a.overlaps(&run_a));
    assert!(!run_a.overlaps(&run_b));
}

#[test]
fn ordinary_paths_preserve_literal_spellings() {
    for path in [
        "photos/cat.jpg",
        "data/100% #1 caf\u{e9}.txt",
        "my file.txt",
        "a b/c d/e f.txt",
        "\u{62a5}\u{544a}/\u{521d}\u{56de}.txt",
        "emoji \u{1f600}.txt",
        ".empty",
        "notes/.empty",
    ] {
        let parsed = path
            .parse::<OrdinaryPath>()
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(parsed.as_str(), path);
        assert_eq!(parsed.to_string(), path);
    }
    // Nothing is normalized: composed and decomposed spellings stay distinct.
    let composed = OrdinaryPath::new("photos/caf\u{e9}.txt".to_owned()).unwrap();
    let decomposed = OrdinaryPath::new("photos/cafe\u{301}.txt".to_owned()).unwrap();
    assert_eq!(composed.as_str(), "photos/caf\u{e9}.txt");
    assert_eq!(decomposed.as_str(), "photos/cafe\u{301}.txt");
    assert_ne!(composed, decomposed);
    // Literal `%` and `#` are ordinary path material even though the internal
    // record key grammar cannot carry them.
    assert!("data/100% #1.txt".parse::<RelativeKey>().is_err());
}

#[test]
fn ordinary_paths_reserve_only_the_root_managed_name() {
    for path in [
        ".hfdrive",
        ".hfdrive/HEAD",
        ".hfdrive/objects/x",
        ".HFDRIVE",
        ".HfDrive",
        ".HFDRIVE/deep/x",
    ] {
        let err = path.parse::<OrdinaryPath>().unwrap_err();
        assert_eq!(err.kind, OrdinaryPathErrorKind::ReservedNamespace);
        assert_eq!(err.path, path);
    }
    for path in [
        // Only the first component is reserved; nested managed-looking names,
        // root names that merely resemble managed keys and other dotfiles are
        // ordinary user paths.
        "team/.hfdrive/readme",
        "team/.HFDRIVE/readme",
        ".hfdrive-notes",
        ".hfdriveX",
        "HEAD",
        "objects",
        "objects/data.bin",
    ] {
        assert!(path.parse::<OrdinaryPath>().is_ok(), "rejected {path:?}");
    }
}

#[test]
fn ordinary_path_errors_carry_the_exact_path() {
    let cases: Vec<(&str, OrdinaryPathErrorKind)> = vec![
        ("", OrdinaryPathErrorKind::Empty),
        // Empty components, including a trailing slash: an object key never
        // ends in `/`; the directory is addressed as its own name.
        ("a//b", OrdinaryPathErrorKind::EmptyComponent),
        ("//a", OrdinaryPathErrorKind::EmptyComponent),
        ("objects/", OrdinaryPathErrorKind::EmptyComponent),
        ("a/../b", OrdinaryPathErrorKind::Traversal),
        ("..", OrdinaryPathErrorKind::Traversal),
        ("./x", OrdinaryPathErrorKind::Traversal),
        (
            "a/b:c.txt",
            OrdinaryPathErrorKind::InvalidName(NameError::ForbiddenCharacter),
        ),
        (
            "a\\b",
            OrdinaryPathErrorKind::InvalidName(NameError::ForbiddenCharacter),
        ),
        (
            "a/b?c",
            OrdinaryPathErrorKind::InvalidName(NameError::ForbiddenCharacter),
        ),
        (
            "a/b\nc",
            OrdinaryPathErrorKind::InvalidName(NameError::ControlCharacter),
        ),
        (
            "CON",
            OrdinaryPathErrorKind::InvalidName(NameError::ReservedDeviceName),
        ),
        (
            "a/con.txt",
            OrdinaryPathErrorKind::InvalidName(NameError::ReservedDeviceName),
        ),
        (
            "x.",
            OrdinaryPathErrorKind::InvalidName(NameError::TrailingDotOrSpace),
        ),
        (
            "a/x ",
            OrdinaryPathErrorKind::InvalidName(NameError::TrailingDotOrSpace),
        ),
    ];
    for (path, kind) in cases {
        let err = path.parse::<OrdinaryPath>().unwrap_err();
        assert_eq!(err.path, path, "for {path:?}");
        assert_eq!(err.kind, kind, "for {path:?}");
    }
    // Component and key length bounds, surfaced with the exact candidate.
    let long_name = format!("a/{}", "x".repeat(256));
    let err = long_name.parse::<OrdinaryPath>().unwrap_err();
    assert_eq!(err.path, long_name);
    assert_eq!(
        err.kind,
        OrdinaryPathErrorKind::InvalidName(NameError::TooLong)
    );
    let long_path = format!("{}.txt", "x".repeat(1024));
    let err = long_path.parse::<OrdinaryPath>().unwrap_err();
    assert_eq!(err.path, long_path);
    assert_eq!(err.kind, OrdinaryPathErrorKind::TooLong);
}

#[test]
fn ordinary_path_components_are_portable_names() {
    let root = OrdinaryPath::new("photos".to_owned()).unwrap();
    assert_eq!(root.name(), "photos");
    assert_eq!(root.parent(), None);

    let dir = root.join("2026").unwrap();
    assert_eq!(dir.as_str(), "photos/2026");
    assert_eq!(dir.name(), "2026");
    assert_eq!(dir.parent(), Some(root.clone()));

    let file = dir.join("caf\u{e9} 100%.jpg").unwrap();
    assert_eq!(file.as_str(), "photos/2026/caf\u{e9} 100%.jpg");
    assert_eq!(file.name(), "caf\u{e9} 100%.jpg");
    assert_eq!(file.parent(), Some(dir.clone()));

    // `join` takes exactly one name; its error carries the exact candidate.
    let err = dir.join("a/b").unwrap_err();
    assert_eq!(err.path, "photos/2026/a/b");
    assert_eq!(
        err.kind,
        OrdinaryPathErrorKind::InvalidName(NameError::ForbiddenCharacter)
    );
    let err = dir.join("..").unwrap_err();
    assert_eq!(err.path, "photos/2026/..");
    assert_eq!(err.kind, OrdinaryPathErrorKind::Traversal);
    let err = dir.join("").unwrap_err();
    assert_eq!(err.path, "photos/2026/");
    assert_eq!(err.kind, OrdinaryPathErrorKind::EmptyComponent);
}

#[test]
fn ordinary_path_join_enforces_the_key_length_bound() {
    let parent = format!(
        "{}/{}/{}/{}",
        "a".repeat(250),
        "b".repeat(250),
        "c".repeat(250),
        "d".repeat(250)
    );
    assert_eq!(parent.len(), 1003);
    let parent = OrdinaryPath::new(parent).unwrap();
    // The joined key bound is exact: 1024 UTF-8 bytes pass, one more fails.
    let at_limit = parent.join(&"e".repeat(20)).unwrap();
    assert_eq!(at_limit.as_str().len(), 1024);
    let path = format!("{}/{}", parent.as_str(), "e".repeat(21));
    let err = parent.join(&"e".repeat(21)).unwrap_err();
    assert_eq!(err.path, path);
    assert_eq!(err.kind, OrdinaryPathErrorKind::TooLong);
}

#[test]
fn half_open_ranges_reject_mismatched_objects_without_overflow() {
    assert!(ByteRange::new(5, 4, 10).is_err());
    assert!(ByteRange::new(0, 11, 10).is_err());
    let eof = ByteRange::new(10, 10, 10).unwrap();
    assert!(eof.is_empty());
    assert!(eof.validate_for(9).is_err());
    let maximal = ByteRange::new(0, u64::MAX, u64::MAX).unwrap();
    assert_eq!(maximal.len(), u64::MAX);
    assert_eq!(maximal.as_range(), 0..u64::MAX);
    assert!(maximal.validate_for(u64::MAX - 1).is_err());
}
