//! Focused ordinary-object transport tests over the production seam: guarded
//! create/replace with exact conditional semantics, validator rejection
//! (missing/weak/stale), ambiguous outcomes resolved by caller-seam
//! size/digest verification, zero-byte objects, bounded streamed chunks,
//! sync-control CAS, and literal special-character paths. The in-memory
//! remote models the wire's conditional semantics exactly; production wires
//! `S3Transport` through the same [`OrdinaryTransport`] seam. No ordinary
//! DELETE exists anywhere — removal stays a manual action.

mod common;

use common::*;
use hfdrive_core::storage::OrdinaryPath;
use hfdrive_publication::transport::{
    ControlKey, ControlRecord, OrdinaryChunks, OrdinaryTransport, verify_ordinary,
};
use hfdrive_publication::{PublicationError, PublishOutcome};
use std::num::NonZeroUsize;
use tokio_util::sync::CancellationToken;

fn key(path: &str) -> OrdinaryPath {
    OrdinaryPath::new(path.to_owned()).unwrap()
}

fn bound(bytes: usize) -> NonZeroUsize {
    NonZeroUsize::new(bytes).expect("nonzero chunk bound")
}

const SPECIAL: &str = "photos/50% off #1 caf\u{e9}.jpg";

#[tokio::test]
async fn guarded_create_places_bytes_and_observation_carries_the_strong_validator() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"v1-bytes");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");

    let write = ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::Committed);
    let evidence = write.evidence().unwrap();
    assert_eq!(evidence.key(), &key);
    assert_eq!(evidence.size(), source.size);

    let observed = ordinary.observe(&lease, &key, &cancel).await.unwrap();
    assert_eq!(observed, *evidence);
    assert_eq!(
        remote.lock().unwrap().bytes(key.as_str()).unwrap(),
        b"v1-bytes"
    );
    assert_eq!(
        observed.etag().as_str(),
        remote.lock().unwrap().etag(key.as_str()).unwrap().as_str()
    );
}

#[tokio::test]
async fn guarded_create_on_an_occupied_key_is_refused_and_bytes_untouched() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"new-bytes");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");
    remote
        .lock()
        .unwrap()
        .seed(key.as_str(), b"existing".to_vec());

    let write = ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::PreconditionFailed);
    assert!(
        write.evidence().is_none(),
        "a refused write carries no destination evidence"
    );
    assert_eq!(
        remote.lock().unwrap().bytes(key.as_str()).unwrap(),
        b"existing"
    );
}

#[tokio::test]
async fn stale_replace_validator_is_refused_and_bytes_untouched() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let v2 = stable_snapshot(&dir, "v2.bin", b"v2");
    let v3 = stable_snapshot(&dir, "v3.bin", b"v3");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");

    ordinary
        .create(
            &lease,
            &key,
            &stable_snapshot(&dir, "v1.bin", b"v1"),
            &cancel,
        )
        .await
        .unwrap();
    let observed = ordinary.observe(&lease, &key, &cancel).await.unwrap();

    // The directly observed validator authorizes exactly one replacement.
    let write = ordinary
        .replace(&lease, &key, &v2, observed.etag(), &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::Committed);
    assert_eq!(write.evidence().unwrap().size(), 2);

    // The now-stale validator is rejected and the destination is untouched.
    let stale = ordinary
        .replace(&lease, &key, &v3, observed.etag(), &cancel)
        .await
        .unwrap();
    assert_eq!(stale.outcome(), PublishOutcome::PreconditionFailed);
    assert!(stale.evidence().is_none());
    assert_eq!(remote.lock().unwrap().bytes(key.as_str()).unwrap(), b"v2");
}

#[tokio::test]
async fn weak_validators_are_never_accepted_as_observations() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");
    for raw in ["W/\"weak\"", "unquoted", "\"a\", \"b\""] {
        remote
            .lock()
            .unwrap()
            .seed_with_etag(key.as_str(), b"x".to_vec(), raw.to_owned());
        assert!(matches!(
            ordinary.observe(&lease, &key, &cancel).await,
            Err(PublicationError::InvalidResponse)
        ));
        assert!(matches!(
            ordinary.open(&lease, &key, bound(64), &cancel).await,
            Err(PublicationError::InvalidResponse)
        ));
    }
}

#[tokio::test]
async fn write_answer_without_destination_evidence_is_never_success() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"bytes");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");
    remote.lock().unwrap().strip_next_write_etag = true;

    let write = ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    assert_eq!(
        write.outcome(),
        PublishOutcome::Ambiguous,
        "unmatched destination is never success"
    );
    assert!(write.evidence().is_none());
    // The bytes did land; the caller settles that through seam verification.
    assert!(
        verify_ordinary(
            &ordinary,
            &lease,
            &key,
            source.size,
            &source.sha256,
            &cancel
        )
        .await
        .unwrap()
        .is_some()
    );
}

#[tokio::test]
async fn ambiguous_writes_settle_through_caller_seam_verification() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"v1");
    let v2 = stable_snapshot(&dir, "v2.bin", b"v2");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");
    remote.lock().unwrap().drop_create_responses = 1;

    let write = ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::Ambiguous);
    assert!(write.evidence().is_none());

    // The caller seam verifies actual size and digest before settling.
    let settled = verify_ordinary(
        &ordinary,
        &lease,
        &key,
        source.size,
        &source.sha256,
        &cancel,
    )
    .await
    .unwrap()
    .expect("the ambiguous create landed exactly");
    assert_eq!(settled.key(), &key);
    assert_eq!(settled.size(), source.size);

    // The settled validator is a valid CAS base for the next transition.
    let write = ordinary
        .replace(&lease, &key, &v2, settled.etag(), &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::Committed);
    assert_eq!(remote.lock().unwrap().bytes(key.as_str()).unwrap(), b"v2");
}

#[tokio::test]
async fn zero_byte_objects_round_trip() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "empty.bin", b"");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("Empty/.empty");

    let write = ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    assert_eq!(write.outcome(), PublishOutcome::Committed);
    assert_eq!(write.evidence().unwrap().size(), 0);

    let observed = ordinary.observe(&lease, &key, &cancel).await.unwrap();
    assert_eq!(observed.size(), 0);

    let mut read = ordinary
        .open(&lease, &key, bound(64), &cancel)
        .await
        .unwrap();
    assert_eq!(read.observed().size(), 0);
    assert!(
        read.next_chunk(&cancel).await.unwrap().is_none(),
        "a zero-byte object yields no chunk"
    );

    assert!(
        verify_ordinary(&ordinary, &lease, &key, 0, &source.sha256, &cancel)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(remote.lock().unwrap().bytes(key.as_str()).unwrap(), b"");
}

#[tokio::test]
async fn streamed_chunks_are_bounded_and_concatenate_to_the_exact_content() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let content: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let source = stable_snapshot(&dir, "big.bin", &content);
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/big.bin");

    ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();

    let chunk_bound = bound(64 * 1024);
    let mut read = ordinary
        .open(&lease, &key, chunk_bound, &cancel)
        .await
        .unwrap();
    let mut collected = Vec::new();
    let mut chunks = 0usize;
    while let Some(chunk) = read.next_chunk(&cancel).await.unwrap() {
        assert!(chunk.len() <= chunk_bound.get(), "chunks are bounded");
        chunks += 1;
        collected.extend_from_slice(&chunk);
    }
    assert!(
        chunks >= 32,
        "large content streams in many bounded chunks, not one buffer"
    );
    assert_eq!(collected, content);

    assert!(
        verify_ordinary(
            &ordinary,
            &lease,
            &key,
            source.size,
            &source.sha256,
            &cancel
        )
        .await
        .unwrap()
        .is_some()
    );
}

#[tokio::test]
async fn seam_verification_rejects_unmatched_destination_bytes() {
    let remote = Remote::new();
    let mut ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"v1-bytes");
    let cancel = CancellationToken::new();
    let lease = lease();
    let gone = key("photos/gone.jpg");
    let key = key("photos/cat.jpg");
    ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();

    // A body that does not reach its evidence is a contract violation, never
    // a quiet success.
    ordinary.short_read = true;
    assert!(matches!(
        verify_ordinary(
            &ordinary,
            &lease,
            &key,
            source.size,
            &source.sha256,
            &cancel
        )
        .await,
        Err(PublicationError::InvalidResponse)
    ));
    ordinary.short_read = false;

    // Different destination content is reported as different, not verified.
    remote
        .lock()
        .unwrap()
        .seed(key.as_str(), b"v1-byte".to_vec());
    assert_eq!(
        verify_ordinary(
            &ordinary,
            &lease,
            &key,
            source.size,
            &source.sha256,
            &cancel
        )
        .await
        .unwrap(),
        None
    );
    // A different size short-circuits without reading the body.
    assert_eq!(
        verify_ordinary(&ordinary, &lease, &key, 999, &source.sha256, &cancel)
            .await
            .unwrap(),
        None
    );
    // An unoccupied key is an observed absence, never a deletion.
    assert!(matches!(
        verify_ordinary(&ordinary, &lease, &gone, 0, &source.sha256, &cancel).await,
        Err(PublicationError::Absent)
    ));
}

#[tokio::test]
async fn sync_control_cas_advances_entry_records_under_the_observed_validator() {
    // The exact CAS semantics the sync control records advance under, over
    // the shared wire model (the transport encodes the same `Precondition`
    // dispatch; see `control_replace_is_per_path_cas_only` and
    // `entry_keys_pin_the_exact_path_hash_derivation` in the transport unit
    // tests for the production-side shape).
    let mut remote = Remote::default();
    let entry = ControlKey::path_entry(&key(SPECIAL));
    let record =
        |base: u8| ControlRecord::new(format!("{{\"base\":{base}}}").into_bytes()).unwrap();
    let key = entry.as_str().to_owned();

    assert_eq!(
        remote.create(&key, record(1).as_bytes().to_vec()),
        PublishOutcome::Committed
    );
    assert_eq!(
        remote.create(&key, record(2).as_bytes().to_vec()),
        PublishOutcome::PreconditionFailed,
        "creation is create-only"
    );
    let (bytes, observed) = remote.get(&key).unwrap();
    assert_eq!(bytes, record(1).as_bytes());

    assert_eq!(
        remote.replace(&key, "\"etag-stale\"", record(2).as_bytes().to_vec()),
        PublishOutcome::PreconditionFailed
    );
    assert_eq!(
        remote.get(&key).unwrap().0,
        record(1).as_bytes(),
        "a refused CAS leaves bytes untouched"
    );

    assert_eq!(
        remote.replace(&key, &observed, record(2).as_bytes().to_vec()),
        PublishOutcome::Committed
    );
    assert_eq!(remote.get(&key).unwrap().0, record(2).as_bytes());
}

#[tokio::test]
async fn special_character_paths_are_literal_end_to_end() {
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "special.bin", b"payload");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key(SPECIAL);

    ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    let observed = ordinary.observe(&lease, &key, &cancel).await.unwrap();
    assert_eq!(
        observed.key().as_str(),
        SPECIAL,
        "the literal key is preserved exactly"
    );
    assert!(
        remote.lock().unwrap().contains(SPECIAL),
        "the remote stores the literal key"
    );
    assert!(
        verify_ordinary(
            &ordinary,
            &lease,
            &key,
            source.size,
            &source.sha256,
            &cancel
        )
        .await
        .unwrap()
        .is_some()
    );
    // The per-path sync record addresses the same literal path.
    assert!(
        ControlKey::path_entry(&key)
            .as_str()
            .starts_with(".hfdrive/sync/entries/")
    );
}

#[tokio::test]
async fn no_unguarded_ordinary_write_method_exists() {
    // The ordinary write surface is exactly `create` (`If-None-Match: *`) and
    // `replace` (`If-Match` on a directly observed strong validator). There is
    // no unconditional write, no native add/copy fallback, no source-only
    // guard, and no ordinary delete/rename-cleanup method anywhere: the
    // service offers no destination guard for deletion, so callers leave the
    // existing bytes untouched and surface the exact manual action. The
    // fixture records the precondition of every write that reached the
    // remote; there is no path that records none.
    let remote = Remote::new();
    let ordinary = FixtureOrdinary::new(remote.clone());
    let dir = tempfile::tempdir().unwrap();
    let source = stable_snapshot(&dir, "cat.bin", b"v1");
    let v2 = stable_snapshot(&dir, "v2.bin", b"v2");
    let cancel = CancellationToken::new();
    let lease = lease();
    let key = key("photos/cat.jpg");

    ordinary
        .create(&lease, &key, &source, &cancel)
        .await
        .unwrap();
    let observed = ordinary.observe(&lease, &key, &cancel).await.unwrap();
    ordinary
        .replace(&lease, &key, &v2, observed.etag(), &cancel)
        .await
        .unwrap();

    let guards = remote.lock().unwrap().write_guards.clone();
    assert_eq!(
        guards,
        vec![
            "If-None-Match: *".to_owned(),
            format!("If-Match: {}", observed.etag().as_str())
        ],
        "every ordinary write carries exactly one destination guard"
    );
}
