//! Durable per-path agreement storage: the local mirror of the shared
//! `.hfdrive/sync/entries/<path-hash>.json` records is keyed by connection and
//! exact path hash, CAS-updated on the stored revision, and never lets an
//! unfinished path transition report up to date. A missing row stays distinct
//! from an agreed Hub deletion, and rows survive restart byte for byte.

mod common;

use common::*;
use hfdrive_core::ids::{ConnectionId, ItemId, OperationId, VersionId};
use hfdrive_core::path_agreement::{
    self, AgreedContent, AgreedDeletion, AgreedState, AgreementBinding, CandidateEvidence,
    DesiredState, DestinationEvidence, PathAgreement, PendingTransition, TransitionEvidence,
    TransitionKind,
};
use hfdrive_core::storage::{DriveBinding, OrdinaryPath, Sha256Digest};
use hfdrive_state::{
    ConnectionMode, PathAgreementRow, SetupDraft, StateError, StatePaths, StateStore,
};

async fn connected(
    store: &StateStore,
    key: hfdrive_core::ids::AccountKey,
) -> (ConnectionId, DriveBinding, ItemId) {
    let drive = binding(key);
    let draft = SetupDraft {
        operation_id: OperationId::new(),
        account_key: key,
        binding: drive.clone(),
        initialize: true,
    };
    let reservation = store.reserve_setup(draft).await.unwrap();
    store
        .attach_setup_preview(
            reservation.setup_id,
            preview_json(std::path::Path::new("C:\\hfdrive-root")),
            std::path::PathBuf::from("C:\\hfdrive-root"),
            ConnectionMode::Writable,
        )
        .await
        .unwrap();
    let connection_id = store
        .finalize_setup(reservation.setup_id)
        .await
        .unwrap()
        .connection_id;
    (connection_id, drive, ItemId::new())
}

fn agreement_binding(drive: &DriveBinding, root_id: ItemId) -> AgreementBinding {
    AgreementBinding {
        owner_id: drive.bucket.owner_id.clone(),
        bucket_id: drive.bucket.bucket_id.clone(),
        workspace_id: drive.workspace_id,
        root_id,
    }
}

fn content() -> AgreedContent {
    AgreedContent {
        size: 5,
        sha256: Sha256Digest::of(b"hello"),
        validator: "\"etag-content\"".to_owned(),
        item_id: ItemId::new(),
        version_id: VersionId::new(),
        revision: OperationId::new(),
    }
}

fn record(
    binding: &AgreementBinding,
    path: &str,
    revision: u64,
    agreed: AgreedState,
) -> PathAgreement {
    PathAgreement {
        schema_version: hfdrive_core::format::SCHEMA_VERSION,
        revision,
        binding: binding.clone(),
        path: OrdinaryPath::new(path.to_owned()).unwrap(),
        agreed,
        pending: None,
    }
}

/// The unfinished rename cleanup of `path`, with its durable operation id and
/// the exact manual action the user still owes.
fn cleanup_record(
    binding: &AgreementBinding,
    path: &str,
    revision: u64,
    operation_id: OperationId,
) -> PathAgreement {
    let mut record = record(binding, path, revision, AgreedState::Present(content()));
    record.pending = Some(PendingTransition {
        operation_id,
        kind: TransitionKind::RenameCleanup,
        desired: DesiredState::RenameCleanup {
            destination: OrdinaryPath::new("photos/new cat.jpg".to_owned()).unwrap(),
        },
        evidence: TransitionEvidence {
            candidate: Some(CandidateEvidence {
                size: 5,
                sha256: Sha256Digest::of(b"hello"),
                upload_id: None,
            }),
            destination: Some(DestinationEvidence {
                size: 5,
                sha256: Sha256Digest::of(b"hello"),
                validator: "\"etag-new\"".to_owned(),
            }),
        },
        intent: None,
        manual_action: Some(
            "Remove the object photos/old cat.jpg in the Hub, then retry.".to_owned(),
        ),
    });
    record
}

fn deleted_record(binding: &AgreementBinding, path: &str, revision: u64) -> PathAgreement {
    record(
        binding,
        path,
        revision,
        AgreedState::Deleted(AgreedDeletion {
            item_id: ItemId::new(),
            revision: OperationId::new(),
        }),
    )
}

fn row(connection_id: ConnectionId, record: &PathAgreement) -> PathAgreementRow {
    PathAgreementRow {
        connection_id,
        path: record.path.clone(),
        path_hash: path_agreement::path_hash(&record.path),
        record_json: String::from_utf8(path_agreement::to_bytes(record).unwrap()).unwrap(),
        revision: record.revision,
        remote_etag: Some(format!("\"etag-{}\"", record.revision)),
        staging_json: None,
    }
}

#[tokio::test]
async fn insert_reads_back_verbatim_and_guards_key_path_and_binding() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);

    let mirror = record(
        &binding,
        "photos/old cat.jpg",
        1,
        AgreedState::Present(content()),
    );
    let mut written = row(connection_id, &mirror);
    written.staging_json = Some(serde_json::json!({"snapshot": "snap-1"}));
    let stored = account
        .insert_path_agreement(written.clone())
        .await
        .unwrap();
    assert!(stored.created_at_ms > 0 && stored.updated_at_ms > 0);
    assert_eq!(
        stored.row, written,
        "the mirror stores the row exactly as written"
    );

    let read = account
        .path_agreement(connection_id, mirror.path.clone())
        .await
        .unwrap()
        .expect("the inserted row reads back");
    assert_eq!(
        read.row.record_json, written.record_json,
        "record bytes are verbatim"
    );
    assert_eq!(read.row.path_hash, path_agreement::path_hash(&mirror.path));
    assert_eq!(read.row.remote_etag, Some("\"etag-1\"".to_owned()));
    assert_eq!(
        read.row.staging_json,
        Some(serde_json::json!({"snapshot": "snap-1"}))
    );

    // Insert is CAS on absence: the stored revision is the actual.
    let conflict = account
        .insert_path_agreement(written.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(
            conflict,
            StateError::RevisionMismatch {
                expected: 0,
                actual: 1
            }
        ),
        "found {conflict:?}"
    );

    // Key/path/binding agreement is validated on every write.
    let wrong_hash = PathAgreementRow {
        path_hash: Sha256Digest::of(b"some other path"),
        ..written.clone()
    };
    assert!(matches!(
        account.insert_path_agreement(wrong_hash).await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let wrong_path = PathAgreementRow {
        path: OrdinaryPath::new("photos/other.jpg".to_owned()).unwrap(),
        ..written.clone()
    };
    assert!(matches!(
        account.insert_path_agreement(wrong_path).await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let wrong_revision = PathAgreementRow {
        revision: 2,
        ..written.clone()
    };
    assert!(matches!(
        account.insert_path_agreement(wrong_revision).await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let foreign = record(
        &AgreementBinding {
            owner_id: hfdrive_core::storage::OwnerId::new("owner-other".to_owned()).unwrap(),
            ..binding.clone()
        },
        "photos/old cat.jpg",
        1,
        AgreedState::Present(content()),
    );
    assert!(matches!(
        account
            .insert_path_agreement(row(connection_id, &foreign))
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let unknown = PathAgreementRow {
        connection_id: ConnectionId::new(),
        ..written.clone()
    };
    assert!(matches!(
        account.insert_path_agreement(unknown).await,
        Err(StateError::UnknownConnection(_))
    ));

    // Noncanonical record bytes are never accepted into the mirror.
    let noncanonical = PathAgreementRow {
        record_json: "{\"format\": \"hfdrive\"}".to_owned(),
        ..written
    };
    assert!(matches!(
        account.insert_path_agreement(noncanonical).await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));
    store.close().await.unwrap();
}

#[tokio::test]
async fn cas_updates_reject_stale_revisions() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);
    let path = "photos/cat.jpg";

    let first = record(&binding, path, 1, AgreedState::Present(content()));
    account
        .insert_path_agreement(row(connection_id, &first))
        .await
        .unwrap();

    // A settled change advances the record revision under the stored one.
    let second = record(
        &binding,
        path,
        2,
        AgreedState::Present(AgreedContent {
            size: 7,
            sha256: Sha256Digest::of(b"goodbye"),
            ..content()
        }),
    );
    let updated = account
        .update_path_agreement(row(connection_id, &second), 1)
        .await
        .unwrap();
    assert_eq!(updated.row.revision, 2);

    // A stale CAS base is rejected with the stored revision.
    let stale = account
        .update_path_agreement(row(connection_id, &second), 1)
        .await
        .unwrap_err();
    assert!(
        matches!(
            stale,
            StateError::RevisionMismatch {
                expected: 1,
                actual: 2
            }
        ),
        "found {stale:?}"
    );

    // An update of a never-mirrored path reports absence as revision 0.
    let absent = record(
        &binding,
        "photos/absent.jpg",
        3,
        AgreedState::Present(content()),
    );
    let missing = account
        .update_path_agreement(row(connection_id, &absent), 5)
        .await
        .unwrap_err();
    assert!(
        matches!(
            missing,
            StateError::RevisionMismatch {
                expected: 5,
                actual: 0
            }
        ),
        "found {missing:?}"
    );

    // The shared record never moves backwards and never changes content
    // without advancing its revision.
    let regressed = account
        .update_path_agreement(row(connection_id, &first), 2)
        .await
        .unwrap_err();
    assert!(matches!(
        regressed,
        StateError::InvalidState {
            entity: "path agreement",
            ..
        }
    ));

    let mut same_revision_changed = row(connection_id, &second);
    same_revision_changed.record_json = String::from_utf8(
        path_agreement::to_bytes(&record(
            &binding,
            path,
            2,
            AgreedState::Present(AgreedContent {
                size: 999,
                sha256: Sha256Digest::of(b"other"),
                ..content()
            }),
        ))
        .unwrap(),
    )
    .unwrap();
    same_revision_changed.remote_etag = Some("\"etag-999\"".to_owned());
    assert!(matches!(
        account
            .update_path_agreement(same_revision_changed, 2)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    // A byte-identical replay is a no-op, not an error and not a rewrite.
    let replay = account
        .update_path_agreement(row(connection_id, &second), 2)
        .await
        .unwrap();
    assert_eq!(replay.row.revision, 2);
    assert_eq!(
        replay.updated_at_ms, updated.updated_at_ms,
        "the replay rewrites nothing"
    );

    // Local staging evidence may move without a shared record change.
    let mut staged = row(connection_id, &second);
    staged.staging_json = Some(serde_json::json!({"transfer": "t-1"}));
    let staged = account.update_path_agreement(staged, 2).await.unwrap();
    assert_eq!(
        staged.row.staging_json,
        Some(serde_json::json!({"transfer": "t-1"}))
    );
    assert_eq!(staged.row.revision, 2);

    // A CAS update never repoints the record at another workspace binding.
    let repointed = record(
        &AgreementBinding {
            root_id: ItemId::new(),
            ..binding.clone()
        },
        path,
        3,
        AgreedState::Present(content()),
    );
    assert!(matches!(
        account
            .update_path_agreement(row(connection_id, &repointed), 2)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));
    store.close().await.unwrap();
}

#[tokio::test]
async fn manual_action_projection_is_narrow_and_preserves_shared_revision_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);
    let operation_id = OperationId::new();
    let shared = cleanup_record(&binding, "photos/old cat.jpg", 4, operation_id);
    account
        .insert_path_agreement(row(connection_id, &shared))
        .await
        .unwrap();

    let mut suppressed = shared.clone();
    suppressed.pending.as_mut().unwrap().manual_action = None;
    assert!(matches!(
        account
            .project_path_agreement_manual_action(row(connection_id, &suppressed), 3)
            .await,
        Err(StateError::RevisionMismatch {
            expected: 3,
            actual: 4
        })
    ));

    let mut changed_agreed = suppressed.clone();
    let AgreedState::Present(content) = &mut changed_agreed.agreed else {
        unreachable!()
    };
    content.size = 999;
    assert!(matches!(
        account
            .project_path_agreement_manual_action(row(connection_id, &changed_agreed), 4)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let mut changed_transition = suppressed.clone();
    changed_transition.pending.as_mut().unwrap().operation_id = OperationId::new();
    assert!(matches!(
        account
            .project_path_agreement_manual_action(row(connection_id, &changed_transition), 4)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let mut changed_binding = suppressed.clone();
    changed_binding.binding.root_id = ItemId::new();
    assert!(matches!(
        account
            .project_path_agreement_manual_action(row(connection_id, &changed_binding), 4)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    // Prepare a projection before newer same-revision local evidence arrives.
    let mut stale_projection = row(connection_id, &suppressed);
    stale_projection.remote_etag = Some("\"etag-stale\"".to_owned());
    stale_projection.staging_json = Some(serde_json::json!({"transfer": "stale"}));
    let mut staged = row(connection_id, &shared);
    staged.remote_etag = Some("\"etag-current\"".to_owned());
    staged.staging_json = Some(serde_json::json!({"transfer": "current"}));
    let staged = account.update_path_agreement(staged, 4).await.unwrap();

    let projected = account
        .project_path_agreement_manual_action(stale_projection, 4)
        .await
        .unwrap();
    let expected = PathAgreementRow {
        record_json: row(connection_id, &suppressed).record_json,
        ..staged.row
    };
    assert_eq!(
        projected.row, expected,
        "the stale projection changes only the manual action"
    );
    assert_eq!(projected.row.revision, 4);
    let projected_record =
        path_agreement::from_bytes(projected.row.record_json.as_bytes()).unwrap();
    let pending = projected_record.pending.unwrap();
    assert_eq!(pending.operation_id, operation_id);
    assert!(pending.manual_action.is_none());
    assert!(
        account
            .list_pending_manual_path_agreements(connection_id, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // The projection exception never weakens the shared-record mirror rule.
    assert!(matches!(
        account
            .update_path_agreement(row(connection_id, &shared), 4)
            .await,
        Err(StateError::InvalidState {
            entity: "path agreement",
            ..
        })
    ));

    let restored = account
        .project_path_agreement_manual_action(row(connection_id, &shared), 4)
        .await
        .unwrap();
    assert_eq!(restored.row.revision, 4);
    assert_eq!(
        restored.row.record_json,
        row(connection_id, &shared).record_json
    );
    assert_eq!(
        account
            .list_pending_manual_path_agreements(connection_id, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn mid_update_race_reports_the_stored_revision_not_the_requested_one() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::new(tmp.path().to_path_buf());
    let store = StateStore::open(paths.clone()).await.unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);
    let path = "photos/cat.jpg";

    account
        .insert_path_agreement(row(
            connection_id,
            &record(&binding, path, 1, AgreedState::Present(content())),
        ))
        .await
        .unwrap();
    let second = record(&binding, path, 2, AgreedState::Present(content()));
    account
        .update_path_agreement(row(connection_id, &second), 1)
        .await
        .unwrap();
    let third = record(&binding, path, 3, AgreedState::Present(content()));
    account
        .update_path_agreement(row(connection_id, &third), 2)
        .await
        .unwrap();
    {
        let raw = rusqlite::Connection::open(paths.account(key).database()).unwrap();
        raw.execute_batch(
            "CREATE TRIGGER path_agreement_race BEFORE UPDATE ON path_agreements
             BEGIN
                 UPDATE path_agreements SET revision = 5
                 WHERE connection_id = NEW.connection_id AND path_hash = NEW.path_hash;
                 SELECT RAISE(IGNORE);
             END;",
        )
        .unwrap();
    }
    let fourth = record(&binding, path, 4, AgreedState::Present(content()));
    let raced = account
        .update_path_agreement(row(connection_id, &fourth), 3)
        .await
        .unwrap_err();
    assert!(
        matches!(
            raced,
            StateError::RevisionMismatch {
                expected: 3,
                actual: 5
            }
        ),
        "found {raced:?}"
    );
    {
        let raw = rusqlite::Connection::open(paths.account(key).database()).unwrap();
        raw.execute_batch("DROP TRIGGER path_agreement_race")
            .unwrap();
    }
    store.close().await.unwrap();
}

#[tokio::test]
async fn agreed_deletion_is_distinct_from_never_uploaded() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);

    // A path never uploaded has no mirror row at all.
    let never = OrdinaryPath::new("photos/never.jpg".to_owned()).unwrap();
    assert!(
        account
            .path_agreement(connection_id, never.clone())
            .await
            .unwrap()
            .is_none()
    );

    // A fresh second device mirroring an agreed Hub deletion lands its row at
    // the shared record's own revision and reads it back as a deletion.
    let deletion = deleted_record(&binding, "photos/gone.jpg", 5);
    account
        .insert_path_agreement(row(connection_id, &deletion))
        .await
        .unwrap();
    let read = account
        .path_agreement(connection_id, deletion.path.clone())
        .await
        .unwrap()
        .expect("the agreed deletion has a row");
    let decoded = path_agreement::from_bytes(read.row.record_json.as_bytes()).unwrap();
    assert!(
        matches!(decoded.agreed, AgreedState::Deleted(_)),
        "the settled deletion is durable proof of an agreed Hub deletion"
    );
    assert_eq!(
        read.row.revision, 5,
        "a fresh device adopts the shared revision"
    );
    assert!(
        account
            .path_agreement(connection_id, never)
            .await
            .unwrap()
            .is_none()
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn pending_manual_cleanup_never_reports_up_to_date() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);

    assert_eq!(
        account
            .work_counts(connection_id)
            .await
            .unwrap()
            .pending_files,
        0
    );
    assert!(
        !account
            .reconciliation_work(connection_id, 0)
            .await
            .unwrap()
            .ready
    );

    let operation_id = OperationId::new();
    let pending = cleanup_record(&binding, "photos/old cat.jpg", 1, operation_id);
    account
        .insert_path_agreement(row(connection_id, &pending))
        .await
        .unwrap();

    let rows = account
        .list_pending_path_agreements(connection_id, 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].row.path, pending.path);
    let decoded = path_agreement::from_bytes(rows[0].row.record_json.as_bytes()).unwrap();
    let transition = decoded
        .pending
        .expect("the cleanup transition is unfinished");
    assert_eq!(
        transition.operation_id, operation_id,
        "the durable operation identity is kept"
    );
    assert_eq!(
        transition.manual_action.as_deref(),
        Some("Remove the object photos/old cat.jpg in the Hub, then retry."),
        "the exact manual action is preserved verbatim"
    );

    assert_eq!(
        account
            .work_counts(connection_id)
            .await
            .unwrap()
            .pending_files,
        1,
        "an unfinished path transition is pending health"
    );
    assert!(
        account
            .reconciliation_work(connection_id, 0)
            .await
            .unwrap()
            .ready,
        "an unfinished path transition never reports up to date"
    );

    // Settling the transition clears the pending-only views.
    let settled = deleted_record(&binding, "photos/old cat.jpg", 2);
    account
        .update_path_agreement(row(connection_id, &settled), 1)
        .await
        .unwrap();
    assert!(
        account
            .list_pending_path_agreements(connection_id, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        account
            .work_counts(connection_id)
            .await
            .unwrap()
            .pending_files,
        0
    );
    assert!(
        !account
            .reconciliation_work(connection_id, 0)
            .await
            .unwrap()
            .ready
    );
    store.close().await.unwrap();
}

#[tokio::test]
async fn mirror_rows_survive_restart_verbatim() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::new(tmp.path().to_path_buf());
    let key = account_key();
    let (connection_id, drive, root, record_json, etag) = {
        let store = StateStore::open(paths.clone()).await.unwrap();
        store.record_account(account_record(key)).await.unwrap();
        let (connection_id, drive, root) = connected(&store, key).await;
        let account = store.open_account(key).await.unwrap();
        let binding = agreement_binding(&drive, root);
        let record = cleanup_record(&binding, "photos/old cat.jpg", 4, OperationId::new());
        let mut written = row(connection_id, &record);
        written.staging_json = Some(serde_json::json!({"operation": "op-1"}));
        account
            .insert_path_agreement(written.clone())
            .await
            .unwrap();
        store.close().await.unwrap();
        (
            connection_id,
            drive,
            root,
            written.record_json,
            written.remote_etag,
        )
    };

    let store = StateStore::open(paths.clone()).await.unwrap();
    let account = store.open_account(key).await.unwrap();
    let read = account
        .path_agreement(
            connection_id,
            OrdinaryPath::new("photos/old cat.jpg".to_owned()).unwrap(),
        )
        .await
        .unwrap()
        .expect("the row survives restart");
    assert_eq!(
        read.row.record_json, record_json,
        "record bytes survive restart verbatim"
    );
    assert_eq!(read.row.remote_etag, etag);
    assert_eq!(
        read.row.staging_json,
        Some(serde_json::json!({"operation": "op-1"}))
    );

    // The CAS token survives restart too.
    let binding = agreement_binding(&drive, root);
    let settled = record(
        &binding,
        "photos/old cat.jpg",
        5,
        AgreedState::Present(content()),
    );
    let updated = account
        .update_path_agreement(row(connection_id, &settled), 4)
        .await
        .unwrap();
    assert_eq!(updated.row.revision, 5);
    store.close().await.unwrap();
}

#[tokio::test]
async fn bounded_paging_lists_every_row_once() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(StatePaths::new(tmp.path().to_path_buf()))
        .await
        .unwrap();
    let key = account_key();
    store.record_account(account_record(key)).await.unwrap();
    let (connection_id, drive, root) = connected(&store, key).await;
    let account = store.open_account(key).await.unwrap();
    let binding = agreement_binding(&drive, root);

    let mut expected = Vec::new();
    for index in 0..5 {
        let path = format!("photos/f{index}.jpg");
        let record = record(&binding, &path, 1, AgreedState::Present(content()));
        account
            .insert_path_agreement(row(connection_id, &record))
            .await
            .unwrap();
        expected.push(path_agreement::path_hash(&record.path));
    }
    expected.sort();

    // The full listing is the whole set in stable keyset order.
    let all = account
        .list_path_agreements(connection_id, None, 10)
        .await
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|entry| entry.row.path_hash)
            .collect::<Vec<_>>(),
        expected
    );

    // Keyset pages of two cover every row exactly once, without overlap.
    let mut covered = Vec::new();
    let mut after = None;
    loop {
        let page = account
            .list_path_agreements(connection_id, after, 2)
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 2);
        after = Some(page.last().unwrap().row.path_hash);
        covered.extend(page.iter().map(|entry| entry.row.path_hash));
    }
    assert_eq!(covered, expected);

    // Every listing is bounded.
    assert!(matches!(
        account.list_path_agreements(connection_id, None, 0).await,
        Err(StateError::InvalidState { .. })
    ));
    assert!(matches!(
        account.list_path_agreements(connection_id, None, 201).await,
        Err(StateError::InvalidState { .. })
    ));
    assert!(matches!(
        account.list_pending_path_agreements(connection_id, 0).await,
        Err(StateError::InvalidState { .. })
    ));
    store.close().await.unwrap();
}

#[tokio::test]
async fn connection_removal_cascades_to_path_agreements() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = StatePaths::new(tmp.path().to_path_buf());
    let key = account_key();
    let connection_id = {
        let store = StateStore::open(paths.clone()).await.unwrap();
        store.record_account(account_record(key)).await.unwrap();
        let (connection_id, drive, root) = connected(&store, key).await;
        let account = store.open_account(key).await.unwrap();
        let binding = agreement_binding(&drive, root);
        let record = record(
            &binding,
            "photos/cat.jpg",
            1,
            AgreedState::Present(content()),
        );
        account
            .insert_path_agreement(row(connection_id, &record))
            .await
            .unwrap();
        account.remove_connection(connection_id).await.unwrap();
        store.close().await.unwrap();
        connection_id
    };

    let conn = rusqlite::Connection::open(paths.account(key).database()).unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM path_agreements", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        rows, 0,
        "removing a connection cascades to its path agreement mirror"
    );
    let _ = connection_id;
}
