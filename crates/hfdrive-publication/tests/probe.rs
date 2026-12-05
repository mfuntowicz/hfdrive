//! Capability-probe tests: exact-key journaling before every effect, owned
//! cleanup of provably-created keys only, interrupted-run resume, and the
//! read-only mode that requires no S3 keys and runs no write probe.

mod common;

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex};

use common::*;
use hfdrive_core::ids::{ConnectionId, GenerationId, WorkspaceId};
use hfdrive_core::storage::{
    ByteRange, DriveBinding, ImmutableKey, ObjectRef, RelativeKey, RemotePrefix, StableSnapshot,
};
use hfdrive_hf::wire_budget::{BudgetConfig, WireBudget};
use hfdrive_hf::{NativeError, NativeLease, ObjectMetadata, PathsInfoReport};
use hfdrive_protocol::ProbeOutcome;
use hfdrive_publication::coordinator::{PublicationNative, UploadEvidence};
use hfdrive_publication::probe::{
    CapabilityProbe, ProbeJournal, ProbeMode, ProbeRequest, ProbeTransport, probe_payload_len,
};
use hfdrive_publication::transport::{BoundedRecord, ProbeKey, ProbeRecord};
use hfdrive_publication::{OpaqueEtag, PublicationError, PublishOutcome};
use hfdrive_state::{ProbeKeyRecord, ProbeKeyState};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct ProbeFaults {
    retain_commits: bool,
    retain_guarded: bool,
    retain_coherence: bool,
    drop_guarded_create_responses: usize,
    drop_coherence_create_responses: usize,
    delay_guarded_create_once: bool,
    deny_guarded_create: bool,
    deny_head_create: bool,
    pending_guarded_create: Option<ProbeRecord>,
    fail_guarded_reads: VecDeque<PublicationError>,
    guarded_creates: usize,
}

struct FaultProbeTransport {
    inner: FixtureProbeTransport,
    guarded: String,
    coherence: String,
    head: String,
    faults: Arc<Mutex<ProbeFaults>>,
}

impl FaultProbeTransport {
    fn new(remote: Arc<Mutex<Remote>>, run_id: GenerationId) -> (Self, Arc<Mutex<ProbeFaults>>) {
        let guarded = ProbeKey::new(*run_id.as_uuid(), "records/guarded.json")
            .unwrap()
            .as_str()
            .to_owned();
        let coherence = ProbeKey::new(*run_id.as_uuid(), "records/coherence.json")
            .unwrap()
            .as_str()
            .to_owned();
        let head = ProbeKey::new(*run_id.as_uuid(), "HEAD")
            .unwrap()
            .as_str()
            .to_owned();
        let faults = Arc::new(Mutex::new(ProbeFaults::default()));
        (
            Self {
                inner: FixtureProbeTransport::new(remote, run_id),
                guarded,
                coherence,
                head,
                faults: faults.clone(),
            },
            faults,
        )
    }
}

impl ProbeTransport for FaultProbeTransport {
    fn read(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        max_bytes: usize,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<BoundedRecord, PublicationError>> + Send {
        async move {
            let guarded = key.as_str() == self.guarded;
            if guarded {
                let failure = self.faults.lock().unwrap().fail_guarded_reads.pop_front();
                if let Some(error) = failure {
                    return Err(error);
                }
            }
            let result = self.inner.read(lease, key, max_bytes, cancel).await;
            let pending = if guarded {
                self.faults.lock().unwrap().pending_guarded_create.take()
            } else {
                None
            };
            if let Some(body) = pending {
                assert!(
                    matches!(&result, Err(PublicationError::Absent)),
                    "the delayed PUT must land after the absent recovery GET"
                );
                let outcome = self.inner.create(lease, key, body, cancel).await?;
                assert_eq!(outcome, PublishOutcome::Committed);
            }
            result
        }
    }

    fn create(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        body: ProbeRecord,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PublishOutcome, PublicationError>> + Send {
        async move {
            let guarded = key.as_str() == self.guarded;
            let coherence = key.as_str() == self.coherence;
            let head = key.as_str() == self.head;
            {
                let mut faults = self.faults.lock().unwrap();
                if guarded {
                    faults.guarded_creates += 1;
                    if faults.deny_guarded_create {
                        return Err(PublicationError::PermissionDenied);
                    }
                    if faults.delay_guarded_create_once {
                        faults.delay_guarded_create_once = false;
                        faults.pending_guarded_create = Some(body);
                        return Ok(PublishOutcome::Ambiguous);
                    }
                }
                if head && faults.deny_head_create {
                    return Err(PublicationError::PermissionDenied);
                }
            }
            let outcome = self.inner.create(lease, key, body, cancel).await?;
            let mut faults = self.faults.lock().unwrap();
            let dropped = if guarded && faults.drop_guarded_create_responses > 0 {
                faults.drop_guarded_create_responses -= 1;
                true
            } else if coherence && faults.drop_coherence_create_responses > 0 {
                faults.drop_coherence_create_responses -= 1;
                true
            } else {
                false
            };
            if dropped {
                Ok(PublishOutcome::Ambiguous)
            } else {
                Ok(outcome)
            }
        }
    }

    fn replace(
        &self,
        lease: &NativeLease,
        key: &ProbeKey,
        expected: &OpaqueEtag,
        body: ProbeRecord,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PublishOutcome, PublicationError>> + Send {
        self.inner.replace(lease, key, expected, body, cancel)
    }

    fn delete_owned(
        &self,
        lease: &NativeLease,
        keys: &[ProbeKey],
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<u32, PublicationError>> + Send {
        async move {
            let (retain_commits, retain_guarded, retain_coherence) = {
                let faults = self.faults.lock().unwrap();
                (
                    faults.retain_commits,
                    faults.retain_guarded,
                    faults.retain_coherence,
                )
            };
            let retained = (retain_commits
                && keys.iter().any(|key| key.as_str().contains("/commits/")))
                || (retain_guarded && keys.iter().any(|key| key.as_str() == self.guarded))
                || (retain_coherence && keys.iter().any(|key| key.as_str() == self.coherence));
            if retained {
                return Err(PublicationError::Transport);
            }
            self.inner.delete_owned(lease, keys, cancel).await
        }
    }
}

fn fault_probe_setup(
    remote: Arc<Mutex<Remote>>,
    run_id: GenerationId,
) -> (
    CapabilityProbe<FixtureJournal, FixtureNative, FaultProbeTransport>,
    FixtureJournal,
    ProbeRequest,
    tempfile::TempDir,
    Arc<Mutex<ProbeFaults>>,
) {
    let staging = tempfile::tempdir().unwrap();
    let request = ProbeRequest {
        run_id,
        connection_id: ConnectionId::new(),
        setup_id: None,
        mode: ProbeMode::Full,
        staging_dir: staging.path().to_owned(),
    };
    let mut drive = drive_binding();
    drive.prefix = request.prefix();
    drive.workspace_id = WorkspaceId::new();
    let (transport, faults) = FaultProbeTransport::new(remote.clone(), run_id);
    let journal = FixtureJournal::default();
    let probe = CapabilityProbe::new(
        journal.clone(),
        FixtureNative::with_drive(remote, drive),
        transport,
        WireBudget::new(BudgetConfig::default()),
    );
    (probe, journal, request, staging, faults)
}

#[derive(Default)]
struct NativeFaults {
    fail_next_snapshot: Option<NativeError>,
    drop_next_snapshot_response: bool,
}

struct FaultNative {
    inner: FixtureNative,
    faults: Arc<Mutex<NativeFaults>>,
}

impl PublicationNative for FaultNative {
    type Ranges = FixtureRanges;

    fn drive(&self) -> &DriveBinding {
        self.inner.drive()
    }

    fn capture_lease(&self) -> Result<NativeLease, NativeError> {
        self.inner.capture_lease()
    }

    fn check_read(
        &self,
        lease: &NativeLease,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<(), NativeError>> + Send {
        self.inner.check_read(lease, cancel)
    }

    fn check_write(
        &self,
        lease: &NativeLease,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<(), NativeError>> + Send {
        self.inner.check_write(lease, cancel)
    }

    fn upload_record(
        &self,
        lease: &NativeLease,
        target: ImmutableKey,
        bytes: Vec<u8>,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<UploadEvidence, NativeError>> + Send {
        self.inner.upload_record(lease, target, bytes, cancel)
    }

    fn upload_snapshot(
        &self,
        lease: &NativeLease,
        snapshot: StableSnapshot,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<UploadEvidence, NativeError>> + Send {
        async move {
            let failure = self.faults.lock().unwrap().fail_next_snapshot.take();
            if let Some(error) = failure {
                return Err(error);
            }
            let evidence = self.inner.upload_snapshot(lease, snapshot, cancel).await?;
            let drop_response = {
                let mut faults = self.faults.lock().unwrap();
                let drop = faults.drop_next_snapshot_response;
                faults.drop_next_snapshot_response = false;
                drop
            };
            if drop_response {
                // The inner fixture has completed ingestion, CAS commit and
                // the exact native bind. Only the response is lost.
                Err(NativeError::Transport)
            } else {
                Ok(evidence)
            }
        }
    }

    fn object_metadata(
        &self,
        lease: &NativeLease,
        key: &RelativeKey,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<Option<ObjectMetadata>, NativeError>> + Send {
        self.inner.object_metadata(lease, key, cancel)
    }

    fn paths_info(
        &self,
        lease: &NativeLease,
        keys: &[RelativeKey],
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<PathsInfoReport, NativeError>> + Send {
        self.inner.paths_info(lease, keys, cancel)
    }

    fn open_range(
        &self,
        lease: &NativeLease,
        object: &ObjectRef,
        range: ByteRange,
        cancel: &CancellationToken,
    ) -> impl Future<Output = Result<FixtureRanges, NativeError>> + Send {
        self.inner.open_range(lease, object, range, cancel)
    }
}

fn native_fault_probe_setup(
    remote: Arc<Mutex<Remote>>,
    run_id: GenerationId,
) -> (
    CapabilityProbe<FixtureJournal, FaultNative, FixtureProbeTransport>,
    FixtureJournal,
    ProbeRequest,
    tempfile::TempDir,
    Arc<Mutex<NativeFaults>>,
) {
    let staging = tempfile::tempdir().unwrap();
    let request = ProbeRequest {
        run_id,
        connection_id: ConnectionId::new(),
        setup_id: None,
        mode: ProbeMode::Full,
        staging_dir: staging.path().to_owned(),
    };
    let mut drive = drive_binding();
    drive.prefix = request.prefix();
    drive.workspace_id = WorkspaceId::new();
    let faults = Arc::new(Mutex::new(NativeFaults::default()));
    let native = FaultNative {
        inner: FixtureNative::with_drive(remote.clone(), drive),
        faults: faults.clone(),
    };
    let journal = FixtureJournal::default();
    let probe = CapabilityProbe::new(
        journal.clone(),
        native,
        FixtureProbeTransport::new(remote, run_id),
        WireBudget::new(BudgetConfig::default()),
    );
    (probe, journal, request, staging, faults)
}

fn probe_setup() -> (
    Arc<std::sync::Mutex<Remote>>,
    CapabilityProbe<FixtureJournal, FixtureNative, FixtureProbeTransport>,
    FixtureJournal,
    ProbeRequest,
    tempfile::TempDir,
) {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let staging = tempfile::tempdir().unwrap();
    let request = ProbeRequest {
        run_id,
        connection_id: ConnectionId::new(),
        setup_id: None,
        mode: ProbeMode::Full,
        staging_dir: staging.path().to_owned(),
    };
    // The native handle writes under exactly the request's owned namespace.
    let mut drive = drive_binding();
    drive.prefix = request.prefix();
    drive.workspace_id = WorkspaceId::new();
    let native = FixtureNative::with_drive(remote.clone(), drive);
    let transport = FixtureProbeTransport::new(remote.clone(), run_id);
    let journal = FixtureJournal::default();
    let probe = CapabilityProbe::new(
        journal.clone(),
        native,
        transport,
        WireBudget::new(BudgetConfig::default()),
    );
    (remote, probe, journal, request, staging)
}

#[tokio::test]
async fn full_probe_measures_every_dimension_and_cleans_up_only_owned_keys() {
    let (remote, probe, journal, request, _staging) = probe_setup();
    let cancel = CancellationToken::new();

    let report = probe.run(&request, &cancel).await.unwrap();
    assert_eq!(
        report.checks.len(),
        8,
        "every dimension is reported exactly once"
    );
    for check in &report.checks {
        assert_eq!(
            check.outcome,
            ProbeOutcome::Passed,
            "dimension {:?} must pass against exact fixture semantics: {check:?}",
            check.kind
        );
    }
    assert!(report.all_passed());
    assert!(report.capabilities.native_write);
    assert!(report.capabilities.xet_upload);
    assert!(report.capabilities.xet_range);
    assert!(report.capabilities.s3_read);
    assert!(report.capabilities.conditional_create);
    assert!(report.capabilities.conditional_replace);
    assert!(report.capabilities.strong_etag);
    assert!(!report.capabilities.read_only);
    assert!(report.wire_bytes.is_some());

    // Cleanup deleted exactly the keys this run created, and every journal row
    // ended `Deleted`. Every created, journaled and cleaned key lives under
    // `.hfdrive/probes/<run-id>/` — nothing else is ever touched.
    assert!(!report.cleanup.deleted.is_empty());
    assert!(report.cleanup.retained.is_empty());
    assert_eq!(report.cleanup.deleted.len(), report.created_keys.len());
    let namespace = format!(".hfdrive/probes/{}/", request.run_id.as_uuid());
    for key in report.created_keys.iter().chain(&report.cleanup.deleted) {
        assert!(
            key.starts_with(&namespace),
            "every created and cleaned key lives under this run's namespace: {key}"
        );
    }
    for (key, state) in journal.states() {
        assert!(
            key.starts_with(&namespace),
            "journaled key outside the owned namespace: {key}"
        );
        assert_eq!(state, ProbeKeyState::Deleted, "key {key} must end deleted");
    }
    let remaining: Vec<String> = {
        let remote = remote.lock().unwrap();
        remote
            .keys_owned()
            .filter(|key| key.starts_with(&namespace))
            .collect()
    };
    assert!(
        remaining.is_empty(),
        "the run's remote keys are gone: {remaining:?}"
    );
    // Nothing survives anywhere: no key was created outside the owned
    // namespace (the retired root-level probe namespace included).
    let remote = remote.lock().unwrap();
    let stray: Vec<String> = remote.keys_owned().collect();
    assert!(
        stray.is_empty(),
        "no remote key survives the run: {stray:?}"
    );
}

#[tokio::test]
async fn same_run_id_on_two_journals_does_not_share_mini_commit_fixtures() {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let (first, _first_journal, first_request, _first_staging, first_faults) =
        fault_probe_setup(remote.clone(), run_id);
    first_faults.lock().unwrap().retain_commits = true;

    let first_report = first
        .run(&first_request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(first_report.all_passed(), "{:?}", first_report.checks);
    let first_commits: Vec<(String, Vec<u8>)> = first_report
        .created_keys
        .iter()
        .filter(|key| key.contains("/commits/"))
        .map(|key| {
            let bytes = remote.lock().unwrap().bytes(key).unwrap();
            (key.clone(), bytes)
        })
        .collect();
    assert_eq!(first_commits.len(), 2, "the mini chain has two commits");
    assert_eq!(first_report.cleanup.retained.len(), 2);

    // A separate device has its own journal partition but explicitly reuses
    // the caller-controlled run ID. Its native writes and cleanup must be
    // disjoint from the first journal's retained mini-commit fixtures.
    let (second, _second_journal, second_request, _second_staging, _second_faults) =
        fault_probe_setup(remote.clone(), run_id);
    assert_ne!(first_request.connection_id, second_request.connection_id);
    let second_report = second
        .run(&second_request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(second_report.all_passed(), "{:?}", second_report.checks);
    for (key, bytes) in &first_commits {
        assert!(
            !second_report.created_keys.contains(key),
            "the second journal reused the first journal's fixture {key}"
        );
        assert_eq!(
            remote.lock().unwrap().bytes(key).as_ref(),
            Some(bytes),
            "the second journal replaced or deleted the first bytes at {key}"
        );
    }

    // The first journal retains exclusive cleanup rights to its own fixtures.
    first_faults.lock().unwrap().retain_commits = false;
    first
        .cleanup(&first_request, &CancellationToken::new())
        .await
        .unwrap();
    for (key, _) in first_commits {
        assert!(!remote.lock().unwrap().contains(&key));
    }
    assert!(remote.lock().unwrap().keys_owned().next().is_none());
}

#[tokio::test]
async fn same_run_id_on_two_journals_cannot_adopt_fixed_records() {
    for name in ["records/coherence.json", "records/guarded.json"] {
        let remote = Remote::new();
        let run_id = GenerationId::new();
        let key = ProbeKey::new(*run_id.as_uuid(), name)
            .unwrap()
            .as_str()
            .to_owned();
        let (first, first_journal, first_request, _first_staging, first_faults) =
            fault_probe_setup(remote.clone(), run_id);
        {
            let mut faults = first_faults.lock().unwrap();
            match name {
                "records/coherence.json" => faults.retain_coherence = true,
                "records/guarded.json" => faults.retain_guarded = true,
                _ => unreachable!(),
            }
        }
        let first_report = first
            .run(&first_request, &CancellationToken::new())
            .await
            .unwrap();
        assert!(first_report.all_passed(), "{:?}", first_report.checks);
        assert_eq!(first_report.cleanup.retained, vec![key.clone()]);
        let first_bytes = remote.lock().unwrap().bytes(&key).unwrap();

        // The second journal's guarded create is unanswered. The destination
        // already holds the first journal's fixture, so owner-specific bytes
        // must prevent the ambiguous outcome from adopting it.
        let (second, second_journal, second_request, _second_staging, second_faults) =
            fault_probe_setup(remote.clone(), run_id);
        assert_ne!(first_request.connection_id, second_request.connection_id);
        {
            let mut faults = second_faults.lock().unwrap();
            match name {
                "records/coherence.json" => faults.drop_coherence_create_responses = 1,
                "records/guarded.json" => faults.drop_guarded_create_responses = 1,
                _ => unreachable!(),
            }
        }
        let second_report = second
            .run(&second_request, &CancellationToken::new())
            .await
            .unwrap();
        assert!(!second_report.created_keys.contains(&key));
        assert!(!second_report.cleanup.deleted.contains(&key));
        assert_eq!(
            second_journal
                .states()
                .into_iter()
                .find(|(candidate, _)| candidate == &key)
                .map(|(_, state)| state),
            Some(ProbeKeyState::NotCreated)
        );
        assert_eq!(
            remote.lock().unwrap().bytes(&key),
            Some(first_bytes),
            "the second journal adopted or deleted the first journal's {name}"
        );
        assert_eq!(
            first_journal
                .states()
                .into_iter()
                .find(|(candidate, _)| candidate == &key)
                .map(|(_, state)| state),
            Some(ProbeKeyState::Created)
        );

        {
            let mut faults = first_faults.lock().unwrap();
            match name {
                "records/coherence.json" => faults.retain_coherence = false,
                "records/guarded.json" => faults.retain_guarded = false,
                _ => unreachable!(),
            }
        }
        first
            .cleanup(&first_request, &CancellationToken::new())
            .await
            .unwrap();
        assert!(!remote.lock().unwrap().contains(&key));
    }
}

#[tokio::test]
async fn unanswered_create_absent_get_stays_pending_until_late_put_is_reconciled() {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let (probe, journal, request, _staging, faults) = fault_probe_setup(remote.clone(), run_id);
    faults.lock().unwrap().delay_guarded_create_once = true;
    let guarded = ProbeKey::new(*run_id.as_uuid(), "records/guarded.json")
        .unwrap()
        .as_str()
        .to_owned();

    // The create response is unanswered and its recovery GET returns 404.
    // Only after that GET does the original PUT become visible.
    let first = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(!first.all_passed());
    assert_eq!(
        journal
            .states()
            .into_iter()
            .find(|(key, _)| key == &guarded)
            .map(|(_, state)| state),
        Some(ProbeKeyState::CreateInFlight),
        "a 404 cannot disclaim an unanswered create"
    );
    assert!(remote.lock().unwrap().contains(&guarded));
    assert_eq!(faults.lock().unwrap().guarded_creates, 1);

    // Resume reconciles the now-visible owner-specific body, cleans it, and
    // only then rearms the fixed key for a complete fresh measurement.
    let resumed = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(resumed.resumed);
    assert!(resumed.all_passed(), "{:?}", resumed.checks);
    assert_eq!(faults.lock().unwrap().guarded_creates, 3);
    assert_eq!(
        journal
            .states()
            .into_iter()
            .find(|(key, _)| key == &guarded)
            .map(|(_, state)| state),
        Some(ProbeKeyState::Deleted)
    );
    assert!(!remote.lock().unwrap().contains(&guarded));
}

#[tokio::test]
async fn retained_fixed_key_cleanup_blocks_rearm_until_delete_converges() {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let (probe, journal, request, _staging, faults) = fault_probe_setup(remote.clone(), run_id);
    faults.lock().unwrap().retain_guarded = true;
    let guarded = ProbeKey::new(*run_id.as_uuid(), "records/guarded.json")
        .unwrap()
        .as_str()
        .to_owned();

    let first = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(first.all_passed(), "{:?}", first.checks);
    assert_eq!(first.cleanup.retained, vec![guarded.clone()]);
    let owned_bytes = remote.lock().unwrap().bytes(&guarded).unwrap();
    assert_eq!(faults.lock().unwrap().guarded_creates, 2);

    // A failed delete of a positively owned fixed key ends the resume before
    // any fresh create can overwrite its Created journal state.
    let blocked = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(blocked.resumed);
    assert_eq!(blocked.cleanup.retained, vec![guarded.clone()]);
    assert_eq!(faults.lock().unwrap().guarded_creates, 2);
    assert!(
        blocked
            .checks
            .iter()
            .all(|check| check.outcome == ProbeOutcome::NotRun)
    );
    assert_eq!(
        journal
            .states()
            .into_iter()
            .find(|(key, _)| key == &guarded)
            .map(|(_, state)| state),
        Some(ProbeKeyState::Created)
    );
    assert_eq!(remote.lock().unwrap().bytes(&guarded), Some(owned_bytes));

    // Once retained cleanup succeeds, the same run can measure and clean up.
    faults.lock().unwrap().retain_guarded = false;
    let resumed = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(resumed.all_passed(), "{:?}", resumed.checks);
    assert_eq!(faults.lock().unwrap().guarded_creates, 4);
    assert_eq!(
        journal
            .states()
            .into_iter()
            .find(|(key, _)| key == &guarded)
            .map(|(_, state)| state),
        Some(ProbeKeyState::Deleted)
    );
    assert!(!remote.lock().unwrap().contains(&guarded));
}

#[tokio::test]
async fn guarded_create_loss_never_cleans_the_existing_writers_key() {
    let (remote, probe, journal, request, _staging) = probe_setup();
    let guarded = ProbeKey::new(*request.run_id.as_uuid(), "records/guarded.json")
        .unwrap()
        .as_str()
        .to_owned();
    let foreign_bytes = br#"{"probe":"another-device"}"#.to_vec();
    remote.lock().unwrap().seed(&guarded, foreign_bytes.clone());

    let report = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(!report.created_keys.contains(&guarded));
    assert!(!report.cleanup.deleted.contains(&guarded));
    assert_eq!(
        journal
            .states()
            .into_iter()
            .find(|(key, _)| key == &guarded)
            .map(|(_, state)| state),
        Some(ProbeKeyState::NotCreated),
        "a lost create guard is not proof this run created the key"
    );
    assert_eq!(
        remote.lock().unwrap().bytes(&guarded),
        Some(foreign_bytes),
        "the other writer's fixture survives this run's cleanup"
    );
}

#[tokio::test]
async fn denied_guarded_and_mini_head_creates_are_not_pending_and_retry() {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let (probe, journal, request, _staging, faults) = fault_probe_setup(remote, run_id);
    {
        let mut faults = faults.lock().unwrap();
        faults.deny_guarded_create = true;
        faults.deny_head_create = true;
    }
    let guarded = ProbeKey::new(*run_id.as_uuid(), "records/guarded.json")
        .unwrap()
        .as_str()
        .to_owned();
    let head = ProbeKey::new(*run_id.as_uuid(), "HEAD")
        .unwrap()
        .as_str()
        .to_owned();

    let first = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(!first.all_passed());
    assert!(first.cleanup.retained.is_empty());
    for key in [&guarded, &head] {
        assert_eq!(
            journal
                .states()
                .into_iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, state)| state),
            Some(ProbeKeyState::NotCreated),
            "a definitive permission denial must settle {key} as NotCreated"
        );
    }

    // Correct the permission fault without changing the run identity. No
    // unresolved create may block this retry or cause a second recovery GET.
    faults.lock().unwrap().deny_guarded_create = false;
    faults.lock().unwrap().deny_head_create = false;
    let second = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(second.resumed);
    assert!(second.all_passed(), "{:?}", second.checks);
    for key in [&guarded, &head] {
        assert_eq!(
            journal
                .states()
                .into_iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, state)| state),
            Some(ProbeKeyState::Deleted)
        );
    }
}

#[tokio::test]
async fn ambiguous_guarded_create_failed_get_stays_unresolved_until_resume() {
    for failure in [PublicationError::Transport, PublicationError::Cancelled] {
        let cancelled = matches!(&failure, PublicationError::Cancelled);
        let remote = Remote::new();
        let run_id = GenerationId::new();
        let (probe, journal, request, _staging, faults) = fault_probe_setup(remote.clone(), run_id);
        faults.lock().unwrap().drop_guarded_create_responses = 1;
        faults.lock().unwrap().fail_guarded_reads.push_back(failure);
        let guarded = ProbeKey::new(*run_id.as_uuid(), "records/guarded.json")
            .unwrap()
            .as_str()
            .to_owned();

        // The guarded PUT commits, its response is lost, and the verification
        // GET fails. Neither transport nor cancellation is evidence that the
        // committed bytes were not created.
        let first = probe.run(&request, &CancellationToken::new()).await;
        if cancelled {
            assert!(matches!(
                first,
                Err(hfdrive_publication::probe::ProbeError::Publication(
                    PublicationError::Cancelled
                ))
            ));
        } else {
            assert!(first.is_ok());
        }
        let committed = remote.lock().unwrap().bytes(&guarded).unwrap();
        assert_eq!(
            journal
                .states()
                .into_iter()
                .find(|(key, _)| key == &guarded)
                .map(|(_, state)| state),
            Some(ProbeKeyState::CreateInFlight)
        );
        assert_eq!(faults.lock().unwrap().guarded_creates, 1);

        // If reconciliation cannot observe the destination, resume stops
        // before another create and leaves the committed bytes untouched.
        faults
            .lock()
            .unwrap()
            .fail_guarded_reads
            .push_back(PublicationError::Transport);
        assert!(matches!(
            probe.run(&request, &CancellationToken::new()).await,
            Err(hfdrive_publication::probe::ProbeError::Publication(
                PublicationError::Transport
            ))
        ));
        assert_eq!(faults.lock().unwrap().guarded_creates, 1);
        assert_eq!(remote.lock().unwrap().bytes(&guarded), Some(committed));

        // A later same-run retry reconciles and cleans the old effect before
        // starting the fresh measurement, which now passes every dimension.
        let report = probe
            .run(&request, &CancellationToken::new())
            .await
            .unwrap();
        assert!(report.resumed);
        assert!(report.all_passed(), "{:?}", report.checks);
        assert_eq!(
            faults.lock().unwrap().guarded_creates,
            3,
            "one unresolved create plus the completed run's create and guard check"
        );
        assert_eq!(
            journal
                .states()
                .into_iter()
                .find(|(key, _)| key == &guarded)
                .map(|(_, state)| state),
            Some(ProbeKeyState::Deleted)
        );
        assert!(!remote.lock().unwrap().contains(&guarded));
    }
}

#[tokio::test]
async fn mismatched_native_namespace_cannot_write_to_a_drive_or_another_probe() {
    for prefix in [
        // the managed workspace prefix: a drive, not this probe run
        ".hfdrive".to_owned(),
        // another run's probe namespace
        format!(".hfdrive/probes/{}", GenerationId::new().as_uuid()),
    ] {
        let remote = Remote::new();
        let mut drive = drive_binding();
        drive.prefix = RemotePrefix::new(prefix).unwrap();
        let existing_key = drive.prefix.head_key().to_string();
        let existing_bytes = b"preexisting remote content".to_vec();
        remote
            .lock()
            .unwrap()
            .seed(&existing_key, existing_bytes.clone());

        let run_id = GenerationId::new();
        let journal = FixtureJournal::default();
        let probe = CapabilityProbe::new(
            journal.clone(),
            FixtureNative::with_drive(remote.clone(), drive),
            FixtureProbeTransport::new(remote.clone(), run_id),
            WireBudget::new(BudgetConfig::default()),
        );
        let staging = tempfile::tempdir().unwrap();
        let request = ProbeRequest {
            run_id,
            connection_id: ConnectionId::new(),
            setup_id: None,
            mode: ProbeMode::Full,
            staging_dir: staging.path().to_owned(),
        };

        assert!(matches!(
            probe.run(&request, &CancellationToken::new()).await,
            Err(hfdrive_publication::probe::ProbeError::Publication(
                PublicationError::KeyOutOfScope
            ))
        ));
        assert!(
            journal.states().is_empty(),
            "a rejected scope must not reserve remote effects"
        );
        let remote = remote.lock().unwrap();
        assert_eq!(remote.bytes(&existing_key), Some(existing_bytes));
        assert_eq!(remote.keys_owned().collect::<Vec<_>>(), vec![existing_key]);
    }
}

#[tokio::test]
async fn interrupted_probe_resumes_reconciles_and_cleans_up() {
    let (probe, journal, request, _staging, faults) =
        native_fault_probe_setup(Remote::new(), GenerationId::new());
    let cancel = CancellationToken::new();

    // Fail the first native upload definitively, before any remote effect.
    // Its key becomes NotCreated and the same run can retry after correction.
    faults.lock().unwrap().fail_next_snapshot = Some(NativeError::InvalidRequest {
        detail: "definite test rejection".to_owned(),
    });
    let error = probe.run(&request, &cancel).await.unwrap_err();
    assert!(matches!(
        error,
        hfdrive_publication::probe::ProbeError::Native(_)
    ));
    let states = journal.states();
    assert_eq!(states.len(), 1, "exactly the payload key was reserved");
    assert!(states[0].0.starts_with(&format!(
        ".hfdrive/probes/{}/objects/",
        request.run_id.as_uuid()
    )));

    // Resume with the same run id: the definitively rejected key is already
    // `NotCreated`, so reconciliation does not hold the fresh run back.
    let report = probe.run(&request, &cancel).await.unwrap();
    assert!(report.resumed);
    assert!(report.all_passed(), "{:?}", report.checks);
    let states = journal.states();
    let reconciled = states
        .iter()
        .find(|(key, _)| {
            key.starts_with(&format!(
                ".hfdrive/probes/{}/objects/",
                request.run_id.as_uuid()
            )) && !report.created_keys.contains(key)
        })
        .expect("the interrupted key is still journaled");
    assert_eq!(
        reconciled.1,
        ProbeKeyState::NotCreated,
        "the aborted upload was absent"
    );
    for key in &report.created_keys {
        assert_eq!(
            journal
                .states()
                .iter()
                .find(|(row, _)| row == key)
                .map(|(_, state)| *state),
            Some(ProbeKeyState::Deleted)
        );
    }

    // Cleanup is idempotent: nothing further to delete.
    let again = probe.cleanup(&request, &cancel).await.unwrap();
    assert!(again.deleted.is_empty());
    assert!(again.retained.is_empty());
}

#[tokio::test]
async fn lost_native_bind_response_keeps_exact_key_pending_without_duplicate_upload() {
    let remote = Remote::new();
    let (probe, journal, request, _staging, faults) =
        native_fault_probe_setup(remote.clone(), GenerationId::new());
    faults.lock().unwrap().drop_next_snapshot_response = true;

    let error = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        hfdrive_publication::probe::ProbeError::Native(NativeError::Transport)
    ));
    let states = journal.states();
    assert_eq!(states.len(), 1, "only the native payload was reserved");
    let (payload_key, state) = states.into_iter().next().unwrap();
    assert!(payload_key.contains("/objects/"));
    assert_eq!(state, ProbeKeyState::CreateInFlight);
    let committed = remote.lock().unwrap().bytes(&payload_key).unwrap();
    assert_eq!(committed.len() as u64, probe_payload_len());

    // The bind committed but its response was lost. Resume must report that
    // exact key and stop before creating a fresh UploadId; remote existence
    // alone must not promote it to cleanup ownership or NotCreated.
    let resumed = probe
        .run(&request, &CancellationToken::new())
        .await
        .unwrap();
    assert!(resumed.resumed);
    assert!(!resumed.all_passed());
    assert!(resumed.created_keys.is_empty());
    assert!(resumed.cleanup.deleted.is_empty());
    assert_eq!(resumed.cleanup.retained, vec![payload_key.clone()]);
    assert_eq!(
        journal.states(),
        vec![(payload_key.clone(), ProbeKeyState::CreateInFlight)]
    );
    let remote = remote.lock().unwrap();
    assert_eq!(remote.bytes(&payload_key), Some(committed));
    assert_eq!(remote.keys_owned().collect::<Vec<_>>(), vec![payload_key]);
}

#[tokio::test]
async fn read_only_probe_requires_no_s3_keys_and_runs_no_write_dimension() {
    let (remote, probe, journal, mut request, _staging) = probe_setup();
    request.mode = ProbeMode::ReadOnly;
    let cancel = CancellationToken::new();

    let report = probe.run(&request, &cancel).await.unwrap();
    assert_eq!(report.checks.len(), 8);
    for check in &report.checks {
        assert_eq!(check.outcome, ProbeOutcome::NotRun, "{check:?}");
        let detail = check.detail.as_deref().unwrap_or_default();
        assert!(
            detail.contains("read-only"),
            "the reason must be explicit: {detail}"
        );
    }
    assert!(report.capabilities.read_only);
    assert!(!report.capabilities.native_write);
    assert!(report.created_keys.is_empty());
    assert!(
        journal.states().is_empty(),
        "no key is journaled without a write probe"
    );

    // No S3 or native payload traffic happened at all.
    let remote = remote.lock().unwrap();
    assert_eq!(remote.s3_reads, 0);
    assert_eq!(remote.s3_writes, 0);
    assert!(
        !remote.keys_owned().next().is_some(),
        "the remote is untouched"
    );
}

#[tokio::test]
async fn probe_transport_refuses_foreign_run_keys() {
    let remote = Remote::new();
    let run_id = GenerationId::new();
    let transport = FixtureProbeTransport::new(remote.clone(), run_id);
    let cancel = CancellationToken::new();
    let lease = common::lease();
    let foreign = ProbeKey::new(GenerationId::new().as_uuid().clone(), "record").unwrap();
    let body = hfdrive_publication::transport::ProbeRecord::new(b"x".to_vec()).unwrap();
    assert!(matches!(
        ProbeTransport::create(&transport, &lease, &foreign, body, &cancel).await,
        Err(PublicationError::KeyOutOfScope)
    ));
    assert!(matches!(
        ProbeTransport::delete_owned(&transport, &lease, &[foreign], &cancel).await,
        Err(PublicationError::KeyOutOfScope)
    ));
    assert!(remote.lock().unwrap().keys_owned().next().is_none());
}

#[test]
fn probe_prefix_is_the_hfdrive_probes_namespace() {
    let run_id = GenerationId::new();
    let request = ProbeRequest {
        run_id,
        connection_id: ConnectionId::new(),
        setup_id: None,
        mode: ProbeMode::Full,
        staging_dir: std::path::PathBuf::new(),
    };
    assert_eq!(
        request.prefix().as_str(),
        format!(".hfdrive/probes/{}", run_id.as_uuid())
    );
}

#[test]
fn old_namespace_keys_are_rejected() {
    let run = *GenerationId::new().as_uuid();
    let key = ProbeKey::new(run, "record").unwrap();
    assert_eq!(key.as_str(), format!(".hfdrive/probes/{run}/record"));
    assert_eq!(ProbeKey::owned_name(run, key.as_str()), Some("record"));
    // The retired root-level probe namespace is never owned: its keys cannot
    // be rebuilt, journaled or cleaned.
    assert_eq!(
        ProbeKey::owned_name(run, &format!("hfdrive-probe/{run}/record")),
        None
    );
    assert_eq!(ProbeKey::owned_name(run, "hfdrive-probe/record"), None);
    assert!(
        ProbeKey::new(run, "hfdrive-probe/record").is_ok(),
        "a name is always resolved under the probes namespace"
    );
    assert!(
        ProbeKey::new(run, "hfdrive-probe/record")
            .unwrap()
            .as_str()
            .starts_with(".hfdrive/probes/")
    );
}

#[tokio::test]
async fn cleanup_rejects_journaled_keys_outside_the_probes_namespace() {
    let (remote, probe, journal, request, _staging) = probe_setup();
    let run_id = *request.run_id.as_uuid();

    // Poisoned journal rows — the retired root namespace and a foreign run —
    // must never authorize a delete: cleanup rejects them before any effect.
    for stale in [
        format!("hfdrive-probe/{run_id}/record"),
        format!(".hfdrive/probes/{}/record", GenerationId::new().as_uuid()),
        format!(".hfdrive/probes/{run_id}/../escape"),
    ] {
        journal
            .reserve(ProbeKeyRecord::reserved(
                request.run_id,
                request.connection_id,
                request.setup_id,
                stale.clone(),
            ))
            .await
            .unwrap();
        journal
            .set_state(
                request.connection_id,
                request.run_id,
                &stale,
                ProbeKeyState::Created,
            )
            .await
            .unwrap();
    }

    let error = probe
        .cleanup(&request, &CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        hfdrive_publication::probe::ProbeError::Publication(PublicationError::KeyOutOfScope)
    ));
    let remote = remote.lock().unwrap();
    assert!(
        remote.keys_owned().next().is_none(),
        "no effect may target keys outside the run namespace"
    );
}
