//! Behavior pins for the per-path agreement record: canonical round-trips,
//! exact entry-key derivation, key/path/binding agreement, the agreed-deletion
//! versus never-uploaded distinction, and the bounds and consistency rules of
//! pending transitions.

use hfdrive_core::format::FormatError;
use hfdrive_core::ids::{ItemId, OperationId, UploadId, VersionId, WorkspaceId};
use hfdrive_core::path_agreement::{
    self, AgreedContent, AgreedDeletion, AgreedState, AgreementBinding, AgreementError,
    CandidateEvidence, DesiredState, DestinationEvidence, PathAgreement, PendingTransition,
    TransitionEvidence, TransitionIntent, TransitionKind, entry_key, path_hash,
};
use hfdrive_core::storage::{BucketId, OrdinaryPath, OwnerId, Sha256Digest};

fn path(text: &str) -> OrdinaryPath {
    OrdinaryPath::new(text.to_owned()).unwrap()
}

fn binding() -> AgreementBinding {
    AgreementBinding {
        owner_id: OwnerId::new("owner-stable-1".to_owned()).unwrap(),
        bucket_id: BucketId::new("bucket-stable-1".to_owned()).unwrap(),
        workspace_id: WorkspaceId::new(),
        root_id: ItemId::new(),
    }
}

fn content() -> AgreedContent {
    AgreedContent {
        size: 12,
        sha256: Sha256Digest::of(b"hello world!"),
        validator: "\"etag-1\"".to_owned(),
        item_id: ItemId::new(),
        version_id: VersionId::new(),
        revision: OperationId::new(),
    }
}

fn deleted() -> AgreedDeletion {
    AgreedDeletion {
        item_id: ItemId::new(),
        revision: OperationId::new(),
    }
}

fn publish_pending() -> PendingTransition {
    PendingTransition {
        operation_id: OperationId::new(),
        kind: TransitionKind::Publish,
        desired: DesiredState::Content {
            size: 12,
            sha256: Sha256Digest::of(b"hello world!"),
        },
        evidence: TransitionEvidence {
            candidate: Some(CandidateEvidence {
                size: 12,
                sha256: Sha256Digest::of(b"hello world!"),
                upload_id: Some(UploadId::new()),
            }),
            destination: Some(DestinationEvidence {
                size: 4,
                sha256: Sha256Digest::of(b"old!"),
                validator: "\"etag-old\"".to_owned(),
            }),
        },
        intent: Some(TransitionIntent {
            item_id: ItemId::new(),
            version_id: VersionId::new(),
            catalog_operation: OperationId::new(),
        }),
        manual_action: None,
    }
}

fn cleanup_pending() -> PendingTransition {
    PendingTransition {
        operation_id: OperationId::new(),
        kind: TransitionKind::RenameCleanup,
        desired: DesiredState::RenameCleanup {
            destination: path("photos/new cat.jpg"),
        },
        evidence: TransitionEvidence {
            candidate: None,
            destination: Some(DestinationEvidence {
                size: 12,
                sha256: Sha256Digest::of(b"hello world!"),
                validator: "\"etag-new\"".to_owned(),
            }),
        },
        intent: None,
        manual_action: Some(
            "Remove the object photos/old cat.jpg in the Hub, then retry.".to_owned(),
        ),
    }
}

fn record(agreed: AgreedState, pending: Option<PendingTransition>) -> PathAgreement {
    PathAgreement {
        schema_version: hfdrive_core::format::SCHEMA_VERSION,
        revision: 3,
        binding: binding(),
        path: path("photos/old cat.jpg"),
        agreed,
        pending,
    }
}

#[test]
fn pending_candidates_match_desired_content_and_all_validators_are_strong() {
    let mut mismatch = publish_pending();
    mismatch.evidence.candidate.as_mut().unwrap().size += 1;
    assert_eq!(
        path_agreement::to_bytes(&record(AgreedState::Present(content()), Some(mismatch))),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    for invalid in ["W/\"weak\"", "unquoted", "\"a\", \"b\""] {
        let mut agreed = content();
        agreed.validator = invalid.to_owned();
        assert_eq!(
            path_agreement::to_bytes(&record(AgreedState::Present(agreed), None)),
            Err(AgreementError::Record(FormatError::InvalidShape))
        );
        let mut pending = publish_pending();
        pending.evidence.destination.as_mut().unwrap().validator = invalid.to_owned();
        assert_eq!(
            path_agreement::to_bytes(&record(AgreedState::Present(content()), Some(pending))),
            Err(AgreementError::Record(FormatError::InvalidShape))
        );
    }
}

#[test]
fn canonical_round_trip_is_byte_stable_for_every_state() {
    let cases = vec![
        record(AgreedState::Present(content()), Some(publish_pending())),
        record(AgreedState::Deleted(deleted()), None),
        record(AgreedState::Present(content()), Some(cleanup_pending())),
    ];
    for record in cases {
        let bytes = path_agreement::to_bytes(&record).unwrap();
        assert!(bytes.len() <= path_agreement::MAX_AGREEMENT_BYTES);
        let decoded = path_agreement::from_bytes(&bytes).unwrap();
        assert_eq!(
            decoded, record,
            "the decoded record must equal the original"
        );
        assert_eq!(
            path_agreement::to_bytes(&decoded).unwrap(),
            bytes,
            "canonical encoding should reproduce the exact bytes"
        );
    }
}

#[test]
fn legacy_content_records_are_stable_and_intent_is_consistent() {
    let mut legacy = publish_pending();
    legacy.intent = None;
    let legacy = record(AgreedState::Present(content()), Some(legacy));
    let bytes = path_agreement::to_bytes(&legacy).unwrap();
    assert!(
        !String::from_utf8(bytes.clone())
            .unwrap()
            .contains("\"intent\"")
    );
    let decoded = path_agreement::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, legacy);
    assert_eq!(path_agreement::to_bytes(&decoded).unwrap(), bytes);

    let mut cleanup = cleanup_pending();
    cleanup.intent = publish_pending().intent;
    assert_eq!(
        path_agreement::to_bytes(&record(AgreedState::Present(content()), Some(cleanup))),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    let mut adopt = publish_pending();
    adopt.kind = TransitionKind::Adopt;
    assert_ne!(
        adopt.intent.as_ref().unwrap().catalog_operation,
        adopt.operation_id
    );
    assert_eq!(
        path_agreement::to_bytes(&record(AgreedState::Present(content()), Some(adopt))),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    let intended = record(AgreedState::Present(content()), Some(publish_pending()));
    let encoded = String::from_utf8(path_agreement::to_bytes(&intended).unwrap()).unwrap();
    let version = intended
        .pending
        .as_ref()
        .unwrap()
        .intent
        .as_ref()
        .unwrap()
        .version_id;
    let partial = encoded.replace(&format!(",\"version_id\":\"{version}\""), "");
    assert_eq!(
        path_agreement::from_bytes(partial.as_bytes()),
        Err(AgreementError::Record(FormatError::MemberError))
    );
}

#[test]
fn decoded_content_transitions_reject_destructive_manual_markers() {
    let mut pending = publish_pending();
    pending.manual_action = Some("blocked".to_owned());
    assert_eq!(
        path_agreement::to_bytes(&record(AgreedState::Present(content()), Some(pending))),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    // Model an old or foreign writer by changing otherwise canonical bytes
    // directly: decoding itself must reject the destructive combination.
    let encoded = String::from_utf8(
        path_agreement::to_bytes(&record(
            AgreedState::Present(content()),
            Some(publish_pending()),
        ))
        .unwrap(),
    )
    .unwrap();
    let marked = encoded.replace(
        "\"manual_action\":null",
        "\"manual_action\":\"Delete this file in the Hub\"",
    );
    assert_ne!(encoded, marked);
    assert_eq!(
        path_agreement::from_bytes(marked.as_bytes()),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );
}

#[test]
fn noncanonical_records_are_rejected() {
    let bytes = path_agreement::to_bytes(&record(AgreedState::Present(content()), None)).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();

    // Insignificant whitespace anywhere is not canonical.
    let spaced = text.replace('{', "{ ").into_bytes();
    assert_eq!(
        path_agreement::from_bytes(&spaced),
        Err(AgreementError::Record(FormatError::NonCanonical))
    );

    // Members must be strictly ascending: `format` before `schema_version` is
    // the canonical order, the reverse spelling is rejected.
    let unordered = text.replace("\"format\":\"hfdrive\",", "").replace(
        "\"schema_version\":1",
        "\"schema_version\":1,\"format\":\"hfdrive\"",
    );
    assert_eq!(
        path_agreement::from_bytes(unordered.as_bytes()),
        Err(AgreementError::Record(FormatError::MemberError))
    );

    // Duplicate members are rejected too.
    let duplicated = text.replace("\"revision\":3,", "\"revision\":3,\"revision\":3,");
    assert_eq!(
        path_agreement::from_bytes(duplicated.as_bytes()),
        Err(AgreementError::Record(FormatError::MemberError))
    );

    // Trailing bytes are not a record.
    let mut trailing = bytes.clone();
    trailing.push(b' ');
    assert_eq!(
        path_agreement::from_bytes(&trailing),
        Err(AgreementError::Record(FormatError::NonCanonical))
    );
}

#[test]
fn foreign_and_out_of_range_records_are_rejected() {
    let mut base = record(AgreedState::Present(content()), None);
    let ok = path_agreement::to_bytes(&base).unwrap();
    let text = String::from_utf8(ok).unwrap();

    // A foreign format identity is never dispatched as an agreement record.
    let foreign = text.replace("\"format\":\"hfdrive\"", "\"format\":\"other\"");
    assert_eq!(
        path_agreement::from_bytes(foreign.as_bytes()),
        Err(AgreementError::Record(FormatError::NotHFDriveFormat))
    );

    // A newer schema is refused, schema 0 is not a shape at all.
    let newer = text.replace("\"schema_version\":1", "\"schema_version\":2");
    assert_eq!(
        path_agreement::from_bytes(newer.as_bytes()),
        Err(AgreementError::Record(FormatError::NewerSchema))
    );
    let zero = text.replace("\"schema_version\":1", "\"schema_version\":0");
    assert_eq!(
        path_agreement::from_bytes(zero.as_bytes()),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    // Revision 0 is reserved for "no record".
    base.revision = 0;
    assert_eq!(
        path_agreement::to_bytes(&base),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    // Unknown, missing and extra members are all foreign.
    let unknown = text.replace(
        "\"schema_version\":1}",
        "\"schema_version\":1,\"surprise\":1}",
    );
    assert_eq!(
        path_agreement::from_bytes(unknown.as_bytes()),
        Err(AgreementError::Record(FormatError::MemberError))
    );
    let missing = text.replace("\"path\":\"photos/old cat.jpg\",", "");
    assert_eq!(
        path_agreement::from_bytes(missing.as_bytes()),
        Err(AgreementError::Record(FormatError::MemberError))
    );

    // Identifier and digest spellings are validated on decode.
    let AgreedState::Present(known) = &base.agreed else {
        panic!("present fixture")
    };
    let bad_id = text.replace(
        &format!("\"item_id\":\"{}\"", known.item_id),
        "\"item_id\":\"not-a-uuid\"",
    );
    assert_eq!(
        path_agreement::from_bytes(bad_id.as_bytes()),
        Err(AgreementError::Record(FormatError::InvalidId))
    );
    let bad_digest = text.replace(
        &format!("\"sha256\":\"{}\"", known.sha256),
        &format!("\"sha256\":\"{}\"", known.sha256.to_string().to_uppercase()),
    );
    assert_eq!(
        path_agreement::from_bytes(bad_digest.as_bytes()),
        Err(AgreementError::Record(FormatError::InvalidDigest))
    );

    // An oversized record exceeds its format size bound on decode; every
    // field bound keeps encoded records far below it.
    assert_eq!(
        path_agreement::from_bytes(&vec![b'x'; path_agreement::MAX_AGREEMENT_BYTES + 1]),
        Err(AgreementError::Record(FormatError::TooLarge))
    );
    let mut big = record(AgreedState::Present(content()), None);
    big.pending = Some(PendingTransition {
        manual_action: Some("x".repeat(path_agreement::MAX_MANUAL_ACTION_BYTES + 1)),
        ..publish_pending()
    });
    assert_eq!(
        path_agreement::to_bytes(&big),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );
}

#[test]
fn entry_key_is_the_sha256_of_the_exact_path() {
    for spelling in [
        "photos/old cat.jpg",
        "photos/cafe\u{301} 100% #1.jpg",
        "photos/caf\u{e9} 100% #1.jpg",
    ] {
        let path = path(spelling);
        assert_eq!(path_hash(&path), Sha256Digest::of(spelling.as_bytes()));
        assert_eq!(
            entry_key(&path).as_str(),
            format!(
                ".hfdrive/sync/entries/{}.json",
                Sha256Digest::of(spelling.as_bytes())
            ),
        );
    }
    // Exact spelling only: NFC and NFD forms are different records.
    let nfc = path("photos/caf\u{e9}.jpg");
    let nfd = path("photos/cafe\u{301}.jpg");
    assert_ne!(entry_key(&nfc), entry_key(&nfd));
}

#[test]
fn wrong_path_hash_and_binding_are_rejected() {
    let record = record(AgreedState::Present(content()), None);
    let key = record.entry_key().as_str().to_owned();
    assert_eq!(record.check_entry_key(&key), Ok(()));

    // The record does not belong to another path's entry key, nor to a
    // tampered key segment.
    let other = entry_key(&path("photos/other.jpg"));
    let mismatch = record.check_entry_key(other.as_str()).unwrap_err();
    assert!(
        matches!(mismatch, AgreementError::EntryKeyMismatch { .. }),
        "{mismatch:?}"
    );
    let tampered = key.replace(".json", "x.json");
    assert!(matches!(
        record.check_entry_key(&tampered),
        Err(AgreementError::EntryKeyMismatch { .. })
    ));

    // Every stable binding field is checked.
    for wrong in [
        AgreementBinding {
            owner_id: OwnerId::new("owner-other".to_owned()).unwrap(),
            ..binding()
        },
        AgreementBinding {
            bucket_id: BucketId::new("bucket-other".to_owned()).unwrap(),
            ..binding()
        },
        AgreementBinding {
            workspace_id: WorkspaceId::new(),
            ..binding()
        },
        AgreementBinding {
            root_id: ItemId::new(),
            ..binding()
        },
    ] {
        assert_eq!(
            record.check_binding(&wrong),
            Err(AgreementError::BindingMismatch)
        );
    }
    assert_eq!(record.check_key_and_binding(&key, &record.binding), Ok(()));
    assert_eq!(
        record.check_key_and_binding(other.as_str(), &record.binding),
        Err(AgreementError::EntryKeyMismatch {
            path: record.path.to_string(),
            key: other.as_str().to_owned(),
        })
    );
}

#[test]
fn agreed_deletion_is_distinct_from_never_uploaded() {
    let tombstone = deleted();
    let deleted_record = record(AgreedState::Deleted(tombstone.clone()), None);
    let bytes = path_agreement::to_bytes(&deleted_record).unwrap();
    let decoded = path_agreement::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.agreed, AgreedState::Deleted(tombstone));
    assert!(
        matches!(decoded.agreed, AgreedState::Deleted(_)),
        "a record carrying the settled deletion is the proof of an agreed Hub deletion"
    );
    // A never-uploaded path has no record at all: no bytes decode to one.
    assert!(path_agreement::from_bytes(b"").is_err());
}

#[test]
fn pending_manual_cleanup_is_exact_and_bounded() {
    let record = record(AgreedState::Present(content()), Some(cleanup_pending()));
    let decoded = path_agreement::from_bytes(&path_agreement::to_bytes(&record).unwrap()).unwrap();
    let pending = decoded.pending.expect("the cleanup transition is pending");
    assert_eq!(pending.kind, TransitionKind::RenameCleanup);
    assert_eq!(
        pending.manual_action.as_deref(),
        Some("Remove the object photos/old cat.jpg in the Hub, then retry.")
    );
    assert_eq!(
        pending.desired,
        DesiredState::RenameCleanup {
            destination: path("photos/new cat.jpg")
        }
    );

    // The manual action is exact text, never empty, unbounded or noisy.
    for bad in [
        "",
        "line\nbreak",
        &"x".repeat(path_agreement::MAX_MANUAL_ACTION_BYTES + 1),
    ] {
        let mut broken = record.clone();
        broken.pending.as_mut().unwrap().manual_action = Some(bad.to_owned());
        assert_eq!(
            path_agreement::to_bytes(&broken),
            Err(AgreementError::Record(FormatError::InvalidShape)),
            "accepted manual action {bad:?}"
        );
    }

    // A rename cleanup whose destination is the path itself is not a rename.
    let mut broken = record.clone();
    broken.pending.as_mut().unwrap().desired = DesiredState::RenameCleanup {
        destination: record.path.clone(),
    };
    assert_eq!(
        path_agreement::to_bytes(&broken),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    // Kind and desired state must agree.
    for (kind, desired) in [
        (
            TransitionKind::Delete,
            DesiredState::Content {
                size: 1,
                sha256: Sha256Digest::of(b"x"),
            },
        ),
        (TransitionKind::Publish, DesiredState::Deleted),
        (
            TransitionKind::Adopt,
            DesiredState::RenameCleanup {
                destination: path("a.jpg"),
            },
        ),
        (TransitionKind::Restore, DesiredState::Deleted),
    ] {
        let mut broken = record.clone();
        let pending = broken.pending.as_mut().unwrap();
        pending.kind = kind;
        pending.desired = desired;
        assert_eq!(
            path_agreement::to_bytes(&broken),
            Err(AgreementError::Record(FormatError::InvalidShape)),
            "accepted {kind:?} with a disagreeing desired state"
        );
    }
}

#[test]
fn content_and_evidence_bounds_are_validated() {
    let mut broken = record(AgreedState::Present(content()), Some(publish_pending()));
    broken.agreed = AgreedState::Present(AgreedContent {
        validator: "x".repeat(path_agreement::MAX_VALIDATOR_BYTES + 1),
        ..content()
    });
    assert_eq!(
        path_agreement::to_bytes(&broken),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    let mut broken = record(AgreedState::Present(content()), Some(publish_pending()));
    broken.pending.as_mut().unwrap().evidence.destination = Some(DestinationEvidence {
        validator: String::new(),
        size: 0,
        sha256: Sha256Digest::of(b""),
    });
    assert_eq!(
        path_agreement::to_bytes(&broken),
        Err(AgreementError::Record(FormatError::InvalidShape))
    );

    // An invalid ordinary path inside the record is rejected with its exact
    // spelling, never rewritten.
    let bytes = path_agreement::to_bytes(&record(AgreedState::Present(content()), None)).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let bad_path = text.replace(
        "\"path\":\"photos/old cat.jpg\"",
        "\"path\":\"photos/../escape.jpg\"",
    );
    let error = path_agreement::from_bytes(bad_path.as_bytes()).unwrap_err();
    assert!(
        matches!(error, AgreementError::Path(_)),
        "the invalid path must surface as a path error, found {error:?}"
    );
}
