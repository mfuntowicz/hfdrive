//! Connection status built from durable state, live runtime health and real
//! on-disk residency. Control transitions retain the last completed residency
//! evidence and explicitly identify a first projection whose metrics are unknown.
//! `updated_at` is that measurement's timestamp; an empty value means no
//! completed measurement, and control transitions never refresh it.

use hfdrive_core::ids::{AccountKey, ConnectionId};
use hfdrive_core::storage::OwnerKind;
use hfdrive_protocol as wire;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::watch;

use crate::sync::{HealthError, RuntimeState, WatchFailure};
use crate::{Provider, StatusPublication, operations::error};

#[derive(Clone, Copy)]
enum ProjectionEvidence {
    Scan,
    LastKnown,
}

#[derive(Clone, Default)]
pub(super) struct CachedConnection {
    /// Evidence is partitioned by the authenticated account even while its
    /// account watch is still publishing an older identity.
    account_key: Option<AccountKey>,
    aggregates: Option<Aggregates>,
    residency: Option<ResidencyMeasurement>,
    /// The newest projection whose control decision this cache carries. Every
    /// projection stamps it — including missing-root scans and LastKnown
    /// controls — so a decision such as a pause is never overwritten by an
    /// older scan. Control fences, `as_control` and inventory ordering use
    /// [`CachedConnection::decision_fence_revision`].
    decision_revision: u64,
    /// The collection token that produced these measurements. Only an actual
    /// `Some(disk)` residency measurement advances it; it orders residency
    /// alone and never re-fences a control decision.
    measurement_revision: u64,
    /// The newest successful registry observation of this connection. Root
    /// availability and residency are separate: an Offline connection still
    /// exists and must survive an older authoritative inventory.
    presence_revision: u64,
    /// A single-connection request registers here before its first await. A
    /// full inventory can therefore fence it even when no row was published.
    inflight_revision: u64,
    /// Newest authoritative full inventory that proved this connection absent.
    /// This is deliberately independent of both display rows and measurements.
    inventory_revision: u64,
    /// Root and baseline reads have independent observation orders. Watch or
    /// request publication order is not evidence about either filesystem or
    /// durable metadata read order.
    root_observation_revision: u64,
    root_available: Option<bool>,
    baseline_observation_revision: u64,
    observed_generation: Option<u64>,
    decision: Option<ProjectionDecision>,
    capability: Option<wire::CapabilityState>,
    unavailable_projection: Option<Projection>,
    counts_current: bool,
    /// The reviewed visibility value and the read that produced it. Public is
    /// only a display fallback when this value is absent; a later review must
    /// never be paired with an older control's Private value.
    visibility: Option<wire::Visibility>,
    visibility_observation_revision: u64,
    /// The explicit resume transition fence. Its revision orders
    /// begin/commit/rollback against scans that captured tentative health;
    /// pause display alone never creates a fence.
    resume_in_flight: bool,
    resume_revision: u64,
    /// Keeps the isolated read worker alive across requests. Its account
    /// handle drops before the store, so final teardown does not leave a
    /// detached queue owner.
    aggregate_reader: Option<Arc<AggregateReader>>,
}

struct AggregateReader {
    account: hfdrive_state::AccountStore,
    _state: hfdrive_state::StateStore,
}

/// One complete watch snapshot and the authenticated identity it belongs to.
/// The tag is derived from that same borrow, never from a later auth read.
#[derive(Clone)]
pub(crate) struct FullStatusSnapshot {
    account_key: Option<AccountKey>,
    snapshot: wire::StatusSnapshot,
}

/// Aggregate readers retired from the publication cache. They move out of the
/// cache under the account publication lock but are closed and joined only
/// after that lock is released, so a held WAL read can never stall account
/// publication — or any other status request — behind the lock.
pub(crate) struct RetiredReaders(Vec<Arc<AggregateReader>>);

impl RetiredReaders {
    pub(crate) fn empty() -> Self {
        Self(Vec::new())
    }

    /// Closes and joins each retired reader's isolated worker. A reader an
    /// in-flight request still holds is left to that owner's final drop, which
    /// closes it outside the publication lock just the same.
    pub(crate) async fn close(self) {
        for reader in self.0 {
            let Ok(AggregateReader {
                account,
                _state: state,
            }) = Arc::try_unwrap(reader)
            else {
                continue;
            };
            drop(account);
            if let Err(error) = state.close().await {
                tracing::warn!(%error, "retired status aggregate reader did not close cleanly");
            }
        }
    }
}

/// Moves every cached aggregate reader out of the publication evidence under
/// the caller's publication lock. No reader is ever dropped while that lock is
/// held: dropping the last owner runs the reader worker's WAL checkpoint and
/// join inline, which would stall every publication and status request behind
/// one held WAL read.
pub(crate) fn take_retired_readers(publication: &mut crate::StatusPublication) -> RetiredReaders {
    let mut retired = Vec::new();
    for cached in publication.evidence.values_mut() {
        let Some(reader) = cached.aggregate_reader.take() else {
            continue;
        };
        if !retired
            .iter()
            .any(|existing| Arc::ptr_eq(existing, &reader))
        {
            retired.push(reader);
        }
    }
    RetiredReaders(retired)
}

/// Retires only evidence that cannot belong to the incoming identity. A
/// verified measurement completed while the account watch lagged is already
/// tagged with the incoming account and must survive its publication replay.
pub(crate) fn retire_departing_account_evidence(
    publication: &mut crate::StatusPublication,
    incoming: Option<AccountKey>,
) -> RetiredReaders {
    let departing = publication
        .evidence
        .iter()
        .filter(|(_, cached)| {
            !incoming.is_some_and(|incoming| cached.account_key == Some(incoming))
        })
        .map(|(connection, _)| *connection)
        .collect::<Vec<_>>();
    let mut retired = RetiredReaders::empty();
    for connection in departing {
        if let Some(mut cached) = publication.evidence.remove(&connection) {
            retire_cached_reader(&mut cached, &mut retired);
        }
    }
    retired
}

fn retire_cached_reader(cached: &mut CachedConnection, retired: &mut RetiredReaders) {
    let Some(reader) = cached.aggregate_reader.take() else {
        return;
    };
    if !retired
        .0
        .iter()
        .any(|existing| Arc::ptr_eq(existing, &reader))
    {
        retired.0.push(reader);
    }
}

/// Replaces cached evidence without dropping an old SQLite reader while the
/// publication lock is held. A newer in-flight request remains registered even
/// when an older request is the one that reaches the merge barrier first.
fn insert_cached_evidence(
    publication: &mut crate::StatusPublication,
    connection: ConnectionId,
    mut evidence: CachedConnection,
    retired: &mut RetiredReaders,
) {
    if let Some(existing) = publication.evidence.get_mut(&connection) {
        if existing.inflight_revision > evidence.inflight_revision
            && existing.inflight_revision > evidence.decision_fence_revision()
        {
            evidence.inflight_revision = existing.inflight_revision;
        }
        if existing.account_key == evidence.account_key {
            evidence.presence_revision = evidence.presence_revision.max(existing.presence_revision);
        }
        if existing.account_key == evidence.account_key
            && existing.resume_revision > evidence.resume_revision
        {
            // A commit or rollback that landed while this projection was in
            // flight owns the transition fence. The older projection may still
            // describe the tentative pause in its own returned row, but it must
            // not re-arm the cache after the transition has settled.
            evidence.resume_revision = existing.resume_revision;
            evidence.resume_in_flight = existing.resume_in_flight;
        }
        let same_reader = match (&existing.aggregate_reader, &evidence.aggregate_reader) {
            (Some(old), Some(new)) => Arc::ptr_eq(old, new),
            (None, None) => true,
            _ => false,
        };
        if !same_reader {
            retire_cached_reader(existing, retired);
        }
    }
    publication.evidence.insert(connection, evidence);
}

fn cached_for_account(cached: &CachedConnection, account: Option<AccountKey>) -> bool {
    match (cached.account_key, account) {
        (Some(cached), Some(account)) => cached == account,
        (None, _) => true,
        _ => false,
    }
}

fn connection_not_found() -> wire::ProtocolError {
    error(
        wire::ProtocolErrorCode::NotFound,
        "The connection does not exist for this account",
    )
}

#[derive(Clone)]
struct ProjectionDecision {
    runtime: RuntimeState,
    paused: bool,
    capability: wire::CapabilityState,
    baseline: hfdrive_state::PublicationBaseline,
    watch: Option<WatchFailure>,
    /// The standing health error: a recorded failure or the pending-evidence
    /// state of an unstarted inventory, projected by its own class.
    work_error: Option<HealthError>,
    /// The exact manual removal instructions still awaiting settlement,
    /// re-read from the durable pending transitions on every projection.
    manual: Vec<String>,
    /// Orders the manual-transition read independently of control, root and
    /// baseline observations. A delayed control cannot republish an
    /// instruction withdrawn by a newer scan.
    manual_observation_revision: u64,
}

impl ProjectionDecision {
    fn project(&self, counts: WorkCounts) -> Projection {
        with_manual_instructions(
            decide_projection(
                self.runtime,
                self.paused,
                self.capability,
                &self.baseline,
                counts,
                self.watch,
                self.work_error.as_ref(),
            ),
            &self.manual,
        )
    }
}

#[derive(Clone)]
pub(super) struct PublishedControl {
    /// Final watch-publication barrier, not a filesystem observation time.
    revision: u64,
    /// Orders the control's root metadata read against scan observations.
    root_observation_revision: u64,
    /// Orders the durable baseline/generation read independently of root and
    /// watch publication observations.
    baseline_observation_revision: u64,
    /// Durable scan generation read with the control's newer baseline.
    observed_generation: Option<u64>,
    /// A committed control retains counts but does not make them current. A
    /// synthetic control for a fresh scan keeps that scan's current marker.
    counts_current: bool,
    decision: ProjectionDecision,
    capability: wire::CapabilityState,
    root_available: bool,
    /// The control's own offline projection when its root was unavailable.
    /// A newer available root instead uses `decision` with the scan's counts.
    unavailable_projection: Projection,
}

struct ProjectedConnection {
    status: wire::ConnectionStatus,
    evidence: CachedConnection,
    decision: ProjectionDecision,
    /// Offline base projection without manual instructions; the winning
    /// manual observation is applied when a merged row is displayed.
    projection: Projection,
    root_available: bool,
    /// Allocated immediately after the root metadata/read scan completes. This
    /// is independent of the scan barrier and the final watch publication.
    root_observation_revision: u64,
    /// Allocated immediately after the baseline and scan-generation reads.
    baseline_observation_revision: u64,
    /// Whether this projection's counters came from a fresh scan rather than
    /// retained control evidence.
    counts_current: bool,
    aggregates_complete: bool,
    residency_known: bool,
}

impl ProjectedConnection {
    #[cfg(test)]
    fn merge_control(self, control: PublishedControl) -> wire::ConnectionStatus {
        self.merge_control_with_evidence(control).0
    }

    /// Merges a projection with the newest control/decision while selecting
    /// root, baseline and manual evidence by their own read revisions. The
    /// returned cache carries the selected observations forward to the next scan.
    fn merge_control_with_evidence(
        self,
        control: PublishedControl,
    ) -> (wire::ConnectionStatus, CachedConnection) {
        let ProjectedConnection {
            mut status,
            mut evidence,
            decision: scanned_decision,
            projection: scanned_projection,
            root_available: scanned_root_available,
            root_observation_revision,
            baseline_observation_revision,
            aggregates_complete,
            residency_known,
            ..
        } = self;
        // Watch publication order does not prove root observation order. The
        // newest root metadata result wins independently of the control decision.
        let control_root_is_newer = control.root_observation_revision > root_observation_revision;
        let root_available = if control_root_is_newer {
            control.root_available
        } else {
            scanned_root_available
        };
        let control_baseline_is_newer =
            control.baseline_observation_revision >= baseline_observation_revision;
        let control_manual_is_newer = control.decision.manual_observation_revision
            >= scanned_decision.manual_observation_revision;
        let mut decision = control.decision.clone();
        if !control_manual_is_newer {
            decision.manual = scanned_decision.manual.clone();
            decision.manual_observation_revision = scanned_decision.manual_observation_revision;
        }
        let observed_generation = if control_baseline_is_newer {
            control.observed_generation
        } else {
            decision.baseline = scanned_decision.baseline.clone();
            status.observed_generation
        };
        let projection = if root_available {
            decision.project(WorkCounts {
                pending_files: status.pending_files,
                dirty_files: status.dirty_files,
                conflict_files: status.conflict_files,
                complete: aggregates_complete,
                current: control.counts_current,
            })
        } else {
            let unavailable = if control_root_is_newer {
                control.unavailable_projection.clone()
            } else {
                scanned_projection.clone()
            };
            with_manual_instructions(unavailable, &decision.manual)
        };
        status.state = projection.state;
        status.capability = control.capability;
        status.observed_commit = decision.baseline.observed_commit.map(|id| *id.as_uuid());
        status.published_commit = decision.baseline.published_commit.map(|id| *id.as_uuid());
        status.applied_commit = decision.baseline.applied_commit.map(|id| *id.as_uuid());
        status.observed_generation = observed_generation;
        let mut last_error = projection.last_error.clone();
        // The counter caveat is appended exactly once: a projection that
        // already carries it (the cold-resume pending-discovery projection)
        // must not show it twice.
        if !aggregates_complete
            && !last_error
                .as_ref()
                .is_some_and(|error| error.message.contains(COUNTS_EVIDENCE))
        {
            add_evidence_error(&mut last_error, COUNTS_EVIDENCE);
        }
        if !residency_known {
            add_evidence_error(&mut last_error, RESIDENCY_EVIDENCE);
        }
        if evidence.visibility.is_none() {
            add_evidence_error(&mut last_error, VISIBILITY_EVIDENCE);
        }
        status.last_error = last_error;

        evidence.root_observation_revision = if control_root_is_newer {
            control.root_observation_revision
        } else {
            root_observation_revision
        };
        evidence.root_available = Some(root_available);
        evidence.baseline_observation_revision = if control_baseline_is_newer {
            control.baseline_observation_revision
        } else {
            baseline_observation_revision
        };
        evidence.observed_generation = observed_generation;
        evidence.decision = Some(decision.clone());
        // The fence follows the winning decision, never an older projection's
        // stamp that merely carried it into this merge.
        evidence.decision_revision = evidence.decision_revision.max(control.revision);
        evidence.capability = Some(control.capability);
        evidence.unavailable_projection = Some(if control_root_is_newer {
            control.unavailable_projection
        } else {
            scanned_projection
        });
        evidence.counts_current = control.counts_current;
        if !decision.paused {
            evidence.resume_in_flight = false;
        }
        (status, evidence)
    }

    fn as_control(&self, revision: u64) -> PublishedControl {
        PublishedControl {
            revision,
            root_observation_revision: self.root_observation_revision,
            baseline_observation_revision: self.baseline_observation_revision,
            observed_generation: self.status.observed_generation,
            counts_current: self.counts_current,
            decision: self.decision.clone(),
            capability: self.status.capability,
            root_available: self.root_available,
            unavailable_projection: self.projection.clone(),
        }
    }

    fn cached_aggregates_are_newer(&self, cached: &CachedConnection) -> bool {
        match (cached.aggregates, self.evidence.aggregates) {
            (Some(candidate), Some(current)) => {
                candidate.observation_revision > current.observation_revision
            }
            (Some(_), None) => true,
            (None, _) => false,
        }
    }

    fn cached_visibility_is_newer(&self, cached: &CachedConnection) -> bool {
        cached.visibility_observation_revision > self.evidence.visibility_observation_revision
    }

    /// Work counters move only with their own completed database observation.
    /// In particular, a newer residency revision cannot make an older counter
    /// snapshot look current.
    fn retain_cached_aggregates(&mut self, cached: &CachedConnection) {
        let Some(aggregates) = cached.aggregates else {
            return;
        };
        self.status.pending_files = aggregates.counts.pending_files;
        self.status.dirty_files = aggregates.counts.dirty_files;
        self.status.conflict_files = aggregates.counts.conflict_files;
        self.status.pending_upload_bytes = aggregates.storage.pending_upload_bytes;
        self.status.pinned_files = aggregates.storage.pinned_files;
        self.status.pin = if aggregates.storage.pin_requests == 0 {
            wire::PinState::Unpinned
        } else if aggregates.storage.pinned_files < aggregates.storage.pin_requests {
            wire::PinState::Partial
        } else {
            wire::PinState::Pinned
        };
        self.evidence.aggregates = Some(aggregates);
    }

    /// Residency retains its independent measurement order. The display row is
    /// only a legacy fallback when no structured residency evidence exists.
    fn retain_cached_residency(
        &mut self,
        cached: &CachedConnection,
        current: Option<&wire::ConnectionStatus>,
    ) {
        if let Some(measurement) = cached.residency.as_ref() {
            self.status.online_only_files = measurement.disk.online_only_files;
            self.status.local_bytes = measurement.disk.local_bytes;
            self.status.hydration = if measurement.disk.partial_files > 0 {
                wire::HydrationState::Partial
            } else if measurement.disk.online_only_files > 0 {
                wire::HydrationState::OnlineOnly
            } else {
                wire::HydrationState::Full
            };
            self.status.updated_at = measurement.measured_at.clone();
        } else if let Some(current) = current {
            self.status.online_only_files = current.online_only_files;
            self.status.local_bytes = current.local_bytes;
            self.status.hydration = current.hydration;
            self.status.updated_at = current.updated_at.clone();
        }
        self.evidence.residency = cached.residency.clone();
        self.evidence.measurement_revision = cached.measurement_revision;
    }

    fn retain_cached_visibility(&mut self, cached: &CachedConnection) {
        self.status.bucket.visibility = cached.visibility.unwrap_or(wire::Visibility::Public);
        self.evidence.visibility = cached.visibility;
        self.evidence.visibility_observation_revision = cached.visibility_observation_revision;
    }
}

impl CachedConnection {
    /// The control/decision fence. Legacy cache entries and test fixtures
    /// stamped only `measurement_revision`; for them that stamp doubles as
    /// the decision fence, keeping their existing behavior unchanged.
    fn decision_fence_revision(&self) -> u64 {
        self.decision_revision.max(self.measurement_revision)
    }

    fn as_control(&self) -> Option<PublishedControl> {
        Some(PublishedControl {
            revision: self.decision_fence_revision(),
            root_observation_revision: self.root_observation_revision,
            baseline_observation_revision: self.baseline_observation_revision,
            observed_generation: self.observed_generation,
            counts_current: self.counts_current,
            decision: self.decision.clone()?,
            capability: self.capability?,
            root_available: self.root_available?,
            unavailable_projection: self.unavailable_projection.clone()?,
        })
    }
}

impl Provider {
    pub(crate) async fn connection_status(
        &self,
        connection: ConnectionId,
    ) -> Result<wire::ConnectionStatus, wire::ProtocolError> {
        loop {
            let (revision, account_generation) = {
                let publication = self.lock_status_publication();
                let revision = self
                    .status_revision
                    .fetch_add(1, Ordering::AcqRel)
                    .wrapping_add(1);
                (revision, publication.account_generation)
            };
            let profile = self.current_account()?;
            let account_key = profile.account_key;
            // Register before reconciliation or any filesystem/database wait.
            // An authoritative full scan can then fence this request even if
            // no display row has ever existed for the connection.
            {
                let mut publication = self.lock_status_publication();
                let cached =
                    publication
                        .evidence
                        .entry(connection)
                        .or_insert_with(|| CachedConnection {
                            account_key: Some(account_key),
                            ..CachedConnection::default()
                        });
                if cached.account_key.is_none() {
                    cached.account_key = Some(account_key);
                }
                if cached.account_key == Some(account_key) {
                    cached.inflight_revision = cached.inflight_revision.max(revision);
                }
            }
            let scanned = async {
                let record = self
                    .state
                    .reconcile_connections()
                    .await
                    .map_err(crate::operations::state_error)?
                    .into_iter()
                    .find(|record| {
                        record.connection_id == connection && record.account_key == account_key
                    })
                    .ok_or_else(connection_not_found)?;
                let aggregates = self.open_aggregate_reader(account_key).await?;
                let projected = self
                    .project_connection(
                        record,
                        ProjectionEvidence::Scan,
                        revision,
                        Some(&aggregates),
                    )
                    .await?;
                Ok(projected)
            }
            .await;
            let projected = match scanned {
                Ok(projected) => projected,
                Err(scan_error) => {
                    {
                        let mut publication = self.lock_status_publication();
                        if let Some(cached) = publication.evidence.get_mut(&connection)
                            && cached.account_key == Some(account_key)
                            && cached.inflight_revision == revision
                        {
                            cached.inflight_revision = 0;
                        }
                    }
                    if self.scan_account_changed(account_generation, account_key) {
                        // If B's watch caught up while the scan was running,
                        // retry against B's new generation rather than turning
                        // its cleared row set into a spurious NotFound.
                        if self
                            .active_profile()
                            .is_some_and(|current| current.account_key == account_key)
                            && self.published_account_key() == Some(account_key)
                        {
                            continue;
                        }
                        // The active request's account can be ahead of its
                        // watch. Without a verified measurement there is no B
                        // row to return, but A's row is not B's error.
                        if self
                            .active_profile()
                            .is_some_and(|current| current.account_key == account_key)
                            && self.published_account_key() != Some(account_key)
                        {
                            return Err(scan_error);
                        }
                        return self.published_connection(connection);
                    }
                    if scan_error.code == wire::ProtocolErrorCode::NotFound {
                        // A full inventory may have retained a row solely for
                        // this newer in-flight read. Its completed NotFound is
                        // the authoritative absence observation, so remove that
                        // row and fence every older successful scan. Only a
                        // successful observation with a newer revision can
                        // restore the connection.
                        let (retired, published) = {
                            let mut publication = self.lock_status_publication();
                            let mut retired = RetiredReaders::empty();
                            let newer_success = publication
                                .evidence
                                .get(&connection)
                                .filter(|cached| cached_for_account(cached, Some(account_key)))
                                .is_some_and(|cached| cached.presence_revision > revision);
                            let newer_control = publication
                                .published_control
                                .get(&connection)
                                .is_some_and(|control| control.revision > revision)
                                || publication
                                    .latest_control
                                    .get(&connection)
                                    .is_some_and(|latest| *latest > revision);
                            if !newer_success && !newer_control {
                                let inflight_revision = publication
                                    .evidence
                                    .get(&connection)
                                    .filter(|cached| cached_for_account(cached, Some(account_key)))
                                    .map_or(0, |cached| {
                                        if cached.inflight_revision > revision {
                                            cached.inflight_revision
                                        } else {
                                            0
                                        }
                                    });
                                if let Some(existing) = publication.evidence.get_mut(&connection) {
                                    retire_cached_reader(existing, &mut retired);
                                }
                                publication.evidence.insert(
                                    connection,
                                    CachedConnection {
                                        account_key: Some(account_key),
                                        decision_revision: revision,
                                        measurement_revision: revision,
                                        inventory_revision: revision,
                                        inflight_revision,
                                        ..CachedConnection::default()
                                    },
                                );
                                publication.published_control.remove(&connection);
                                publication.latest_control.remove(&connection);
                                let connections = self
                                    .status
                                    .borrow()
                                    .connections
                                    .iter()
                                    .filter(|status| status.connection_id != *connection.as_uuid())
                                    .cloned()
                                    .collect::<Vec<_>>();
                                (retired, self.publish_connections(connections))
                            } else {
                                (retired, Ok(()))
                            }
                        };
                        retired.close().await;
                        published?;
                    }
                    return Err(scan_error);
                }
            };

            enum PublicationOutcome {
                Return(Result<wire::ConnectionStatus, wire::ProtocolError>),
            }
            let (outcome, retired) = {
                let mut publication = self.lock_status_publication();
                if self
                    .active_profile()
                    .is_none_or(|current| current.account_key != account_key)
                {
                    // The request itself is obsolete. Return only the current
                    // watch's connection, never the abandoned account's evidence.
                    (
                        PublicationOutcome::Return(self.published_connection(connection)),
                        RetiredReaders::empty(),
                    )
                } else {
                    let removal_won = publication.evidence.get(&connection).is_some_and(|cached| {
                        cached_for_account(cached, Some(account_key))
                            && cached.inventory_revision > revision
                            && cached.presence_revision <= cached.inventory_revision
                            && cached.decision_fence_revision() <= cached.inventory_revision
                            && cached.inflight_revision <= revision
                            && publication
                                .published_control
                                .get(&connection)
                                .is_none_or(|control| control.revision <= cached.inventory_revision)
                            && publication
                                .latest_control
                                .get(&connection)
                                .is_none_or(|latest| *latest <= cached.inventory_revision)
                    });
                    if removal_won {
                        (
                            PublicationOutcome::Return(Err(connection_not_found())),
                            RetiredReaders::empty(),
                        )
                    } else if self.published_account_key() != Some(account_key) {
                        // B is authenticated but its account watch still names
                        // A. Return B directly, but use the same actual-
                        // measurement merge as a published scan. In particular,
                        // a cold missing-root scan must retain B's newer bytes.
                        let mut retired = RetiredReaders::empty();
                        let status = merge_scanned_connections_for_account(
                            &mut publication,
                            Some(account_key),
                            revision,
                            &[],
                            vec![(connection, projected)],
                            false,
                            &mut retired,
                        )
                        .into_iter()
                        .next()
                        .ok_or_else(connection_not_found);
                        (PublicationOutcome::Return(status), retired)
                    } else if publication.account_generation != account_generation
                        && self
                            .active_profile()
                            .is_none_or(|current| current.account_key != account_key)
                    {
                        (
                            PublicationOutcome::Return(self.published_connection(connection)),
                            RetiredReaders::empty(),
                        )
                    } else {
                        // A same-account generation change is the watch catching
                        // up, not invalidation of this verified B measurement.
                        // Merge it against B's current rows and newer controls;
                        // only an actually different account is obsolete.
                        let current = self
                            .status
                            .borrow()
                            .connections
                            .iter()
                            .find(|status| status.connection_id == *connection.as_uuid())
                            .cloned();
                        let mut retired = RetiredReaders::empty();
                        let status = merge_scanned_connections(
                            &mut publication,
                            revision,
                            current.as_slice(),
                            vec![(connection, projected)],
                            false,
                            &mut retired,
                        )
                        .into_iter()
                        .next();
                        let result = match status {
                            None => Err(connection_not_found()),
                            Some(status) => {
                                let mut connections = self.status.borrow().connections.clone();
                                if let Some(existing) = connections.iter_mut().find(|existing| {
                                    existing.connection_id == *connection.as_uuid()
                                }) {
                                    *existing = status.clone();
                                } else {
                                    connections.push(status.clone());
                                }
                                self.publish_connections(connections).map(|_| status)
                            }
                        };
                        (PublicationOutcome::Return(result), retired)
                    }
                }
            };
            // No publication guard exists outside the block above, so every
            // reader close/join is outside the lock on every outcome.
            retired.close().await;
            // Reader retirement can wait on a held WAL read. The account may
            // change during that await; never return the abandoned account's
            // successful single-status reply after the close completes.
            if self
                .active_profile()
                .is_none_or(|current| current.account_key != account_key)
            {
                return self.published_connection(connection);
            }
            match outcome {
                PublicationOutcome::Return(result) => return result,
            }
        }
    }

    /// Fences the actual paused/inactive → running effect, not a previously
    /// displayed pause. The caller has already established from pre-effect
    /// engine health that this resume is a real transition.
    pub(super) fn begin_status_resume_transition(
        &self,
        connection: ConnectionId,
        account_key: AccountKey,
    ) {
        let revision = self
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let mut publication = self.lock_status_publication();
        let cached = publication
            .evidence
            .entry(connection)
            .or_insert_with(|| CachedConnection {
                account_key: Some(account_key),
                ..CachedConnection::default()
            });
        if cached.account_key.is_none() {
            cached.account_key = Some(account_key);
        }
        if cached.account_key == Some(account_key) {
            cached.resume_in_flight = true;
            cached.resume_revision = revision;
        }
    }

    /// Settles the fence at the durable successful resume commit, before the
    /// fallible status projection. A projection failure must not leave the
    /// committed running connection paused by its own transition fence.
    pub(super) fn commit_status_resume_transition(
        &self,
        connection: ConnectionId,
        account_key: AccountKey,
    ) {
        let revision = self
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let mut publication = self.lock_status_publication();
        if let Some(cached) = publication
            .evidence
            .get_mut(&connection)
            .filter(|cached| cached_for_account(cached, Some(account_key)))
        {
            cached.resume_in_flight = false;
            cached.resume_revision = revision;
        }
    }

    /// Settles the fence after a failed resume has restored its pre-effect
    /// runtime state. A scan that captured the tentative health may still
    /// return its paused row, but cannot re-arm this newer cache revision.
    pub(super) fn rollback_status_resume_transition(
        &self,
        connection: ConnectionId,
        account_key: AccountKey,
    ) {
        let revision = self
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let mut publication = self.lock_status_publication();
        if let Some(cached) = publication
            .evidence
            .get_mut(&connection)
            .filter(|cached| cached_for_account(cached, Some(account_key)))
        {
            cached.resume_in_flight = false;
            cached.resume_revision = revision;
        }
    }

    fn published_connection(
        &self,
        connection: ConnectionId,
    ) -> Result<wire::ConnectionStatus, wire::ProtocolError> {
        // During account-watch lag the displayed rows still belong to the old
        // identity. They are a valid fallback only when the active identity
        // and published identity agree; otherwise an obsolete A request must
        // not receive a successful A response after B has authenticated.
        if self.active_profile().map(|profile| profile.account_key) != self.published_account_key()
        {
            return Err(connection_not_found());
        }
        self.status
            .borrow()
            .connections
            .iter()
            .find(|status| status.connection_id == *connection.as_uuid())
            .cloned()
            .ok_or_else(connection_not_found)
    }

    fn scan_account_changed(
        &self,
        account_generation: u64,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> bool {
        let publication = self.lock_status_publication();
        publication.account_generation != account_generation
            || self.published_account_key() != Some(account_key)
            || self
                .active_profile()
                .is_none_or(|current| current.account_key != account_key)
    }

    async fn open_aggregate_reader(
        &self,
        account_key: hfdrive_core::ids::AccountKey,
    ) -> Result<Arc<AggregateReader>, wire::ProtocolError> {
        // StateStore's worker serializes control mutations and their metadata
        // reads. A second, reusable worker owns only aggregate reads, so an
        // executing COUNT cannot delay a committed pause/resume and finishing
        // a request never runs reader teardown or a WAL checkpoint inline.
        if let Some(reader) = self
            .lock_status_publication()
            .evidence
            .values()
            .filter(|cached| cached.account_key.is_none_or(|key| key == account_key))
            .filter_map(|cached| cached.aggregate_reader.as_ref())
            .find(|reader| reader.account.account_key() == account_key)
            .cloned()
        {
            return Ok(reader);
        }
        let state = hfdrive_state::StateStore::open(self.paths.clone())
            .await
            .map_err(crate::operations::state_error)?;
        let account = state
            .open_account(account_key)
            .await
            .map_err(crate::operations::state_error)?;
        Ok(Arc::new(AggregateReader {
            account,
            _state: state,
        }))
    }

    /// Test fixtures explicitly join the retained reader worker before their
    /// temporary SQLite directory is removed. Normal requests keep reusing the
    /// reader; only an account change or this final close joins its worker.
    #[cfg(test)]
    pub(crate) async fn close_aggregate_readers_for_test(&self) {
        let retired = take_retired_readers(&mut self.lock_status_publication());
        for reader in retired.0 {
            let AggregateReader {
                account,
                _state: state,
            } = Arc::try_unwrap(reader)
                .unwrap_or_else(|_| panic!("status aggregate reader still has an owner"));
            drop(account);
            state
                .close()
                .await
                .expect("status aggregate reader state worker closes");
        }
    }

    fn current_full_status_snapshot(&self) -> FullStatusSnapshot {
        let snapshot = self.status.borrow().clone();
        let account_key = snapshot
            .account
            .profile
            .as_ref()
            .and_then(|profile| profile.account_key.parse().ok());
        FullStatusSnapshot {
            account_key,
            snapshot,
        }
    }

    fn validate_full_status_account(
        &self,
        expected: Option<AccountKey>,
        published: Option<AccountKey>,
    ) -> Result<(), wire::ProtocolError> {
        let active = self.active_profile().map(|profile| profile.account_key);
        if active != expected || active != published {
            return Err(error(
                wire::ProtocolErrorCode::Busy,
                "The active account status is still being published; retry for the matching account snapshot",
            ));
        }
        Ok(())
    }

    fn finish_full_status_snapshot(
        &self,
        result: Result<Vec<wire::ConnectionStatus>, wire::ProtocolError>,
    ) -> Result<FullStatusSnapshot, wire::ProtocolError> {
        let current = self.current_full_status_snapshot();
        self.validate_full_status_account(current.account_key, current.account_key)?;
        result.map(|_| current)
    }

    fn revalidate_full_status_snapshot(
        &self,
        result: Result<FullStatusSnapshot, wire::ProtocolError>,
    ) -> Result<FullStatusSnapshot, wire::ProtocolError> {
        let current = self.current_full_status_snapshot();
        let expected = result
            .as_ref()
            .ok()
            .map_or(current.account_key, |snapshot| snapshot.account_key);
        self.validate_full_status_account(expected, current.account_key)?;
        result.map(|_| current)
    }

    /// The second watch borrow is a reply boundary too: both the collected
    /// snapshot and the snapshot actually returned must belong to the still
    /// active identity. Strict Option equality also rejects signed-out A rows.
    pub(crate) fn validate_full_status_reply(
        &self,
        collected: &FullStatusSnapshot,
    ) -> Result<wire::StatusSnapshot, wire::ProtocolError> {
        let current = self.current_full_status_snapshot();
        self.validate_full_status_account(collected.account_key, current.account_key)?;
        Ok(current.snapshot)
    }

    pub(crate) async fn connection_statuses(
        &self,
    ) -> Result<Vec<wire::ConnectionStatus>, wire::ProtocolError> {
        self.full_status_snapshot()
            .await
            .map(|snapshot| snapshot.snapshot.connections)
    }

    pub(crate) async fn full_status_snapshot(
        &self,
    ) -> Result<FullStatusSnapshot, wire::ProtocolError> {
        type CollectionResult = Result<FullStatusSnapshot, wire::ProtocolError>;
        enum Admission {
            Lead { revision: u64, generation: u64 },
            Wait(watch::Receiver<Option<CollectionResult>>),
        }

        let (revision, account_generation) = loop {
            let admission = {
                let mut collection = self
                    .status_collection
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let publication = self.lock_status_publication();
                let generation = publication.account_generation;
                if let Some(flight) = collection.flights.get_mut(&generation) {
                    #[cfg(test)]
                    {
                        flight.waiters += 1;
                    }
                    Admission::Wait(flight.result.subscribe())
                } else {
                    let revision = self
                        .status_revision
                        .fetch_add(1, Ordering::AcqRel)
                        .wrapping_add(1);
                    let (result, _) = watch::channel(None);
                    collection.flights.insert(
                        generation,
                        crate::StatusCollectionFlight {
                            revision,
                            result,
                            #[cfg(test)]
                            waiters: 0,
                        },
                    );
                    Admission::Lead {
                        revision,
                        generation,
                    }
                }
            };
            match admission {
                Admission::Lead {
                    revision,
                    generation,
                } => break (revision, generation),
                Admission::Wait(mut result) => {
                    if let Some(result) = result.borrow_and_update().clone() {
                        return self.revalidate_full_status_snapshot(result);
                    }
                    while result.changed().await.is_ok() {
                        if let Some(result) = result.borrow_and_update().clone() {
                            return self.revalidate_full_status_snapshot(result);
                        }
                    }
                    // A cancelled leader removes its flight and closes the
                    // channel. Retry admission so one waiter becomes leader.
                }
            }
        };

        let leader = CollectionLeader {
            provider: self,
            revision,
            generation: account_generation,
            completed: false,
        };
        let result = self
            .collect_connection_statuses(revision, account_generation)
            .await;
        let result = self.finish_full_status_snapshot(result);
        leader.complete(result.clone());
        result
    }

    async fn collect_connection_statuses(
        &self,
        revision: u64,
        account_generation: u64,
    ) -> Result<Vec<wire::ConnectionStatus>, wire::ProtocolError> {
        let Some(profile) = self.active_profile() else {
            let (retired, published) = {
                let mut publication = self.lock_status_publication();
                if publication.account_generation != account_generation
                    || self.published_account_key().is_some()
                    || self.active_profile().is_some()
                {
                    return Ok(self.status.borrow().connections.clone());
                }
                publication.latest_control.clear();
                publication.published_control.clear();
                let retired = take_retired_readers(&mut publication);
                publication.evidence.clear();
                let published = self.publish_connections(Vec::new());
                (retired, published)
            };
            // The lock is released before any reader is closed and joined: a
            // held WAL read must never stall status machinery behind it.
            retired.close().await;
            published?;
            return Ok(Vec::new());
        };
        let scanned: Result<Vec<(ConnectionId, ProjectedConnection)>, wire::ProtocolError> =
            async {
                let records = self
                    .state
                    .reconcile_connections()
                    .await
                    .map_err(crate::operations::state_error)?
                    .into_iter()
                    .filter(|record| record.account_key == profile.account_key)
                    .collect::<Vec<_>>();
                if records.is_empty() {
                    return Ok(Vec::new());
                }
                let aggregates = self.open_aggregate_reader(profile.account_key).await?;
                let mut statuses = Vec::with_capacity(records.len());
                for record in records {
                    let connection = record.connection_id;
                    let projected = self
                        .project_connection(
                            record,
                            ProjectionEvidence::Scan,
                            revision,
                            Some(&aggregates),
                        )
                        .await?;
                    statuses.push((connection, projected));
                }
                Ok(statuses)
            }
            .await;
        let statuses = match scanned {
            Ok(statuses) => statuses,
            Err(scan_error) => {
                if self.scan_account_changed(account_generation, profile.account_key) {
                    return Ok(self.status.borrow().connections.clone());
                }
                return Err(scan_error);
            }
        };

        let (merged, published, retired) = {
            let mut publication = self.lock_status_publication();
            if self.published_account_key() != Some(profile.account_key)
                || self
                    .active_profile()
                    .is_none_or(|current| current.account_key != profile.account_key)
            {
                let current = self.status.borrow().connections.clone();
                drop(publication);
                drop(statuses);
                return Ok(current);
            }
            // A generation change with the same authenticated/published
            // identity is watch catch-up. Merge this verified collection into
            // that generation instead of publishing its cleared row set.
            // Controls and single-connection measurements published after this
            // scan's barrier win for their exact connection. Unscanned rows with
            // newer measurements (including a newly connected drive) stay present.
            // This full inventory also tombstones rows it authoritatively removed.
            let current = self.status.borrow().connections.clone();
            let mut retired = RetiredReaders::empty();
            let merged = merge_scanned_connections(
                &mut publication,
                revision,
                &current,
                statuses,
                true,
                &mut retired,
            );
            let published = self.publish_connections(merged.clone());
            (merged, published, retired)
        };
        retired.close().await;
        published?;
        Ok(merged)
    }

    /// Publishes one committed control transition without collecting residency
    /// evidence for this or any other drive. Count/storage reads and all other
    /// waits stay outside the publication lock. If a scan publishes while this
    /// projection is in flight, its latest completed measurements merge into
    /// the committed control at the publication barrier without restarting it.
    pub(crate) async fn publish_connection_control(
        &self,
        record: hfdrive_state::ConnectionRecord,
    ) -> Result<(), wire::ProtocolError> {
        let account_key = record.account_key;
        let connection = record.connection_id;
        let revision = {
            let mut publication = self.lock_status_publication();
            // Authentication can advance before its watch publication catches
            // up. Retain the committed control for replay instead of dropping
            // the new account's only control event. A stale worker for any
            // other identity is not admitted to the queue.
            if self.published_account_key() != Some(account_key) {
                if self
                    .active_profile()
                    .is_some_and(|profile| profile.account_key == account_key)
                {
                    let pending = publication.pending_controls.entry(account_key).or_default();
                    if let Some(existing) = pending
                        .iter_mut()
                        .find(|record| record.connection_id == connection)
                    {
                        *existing = record;
                    } else {
                        pending.push(record);
                    }
                }
                return Ok(());
            }
            let revision = self
                .status_revision
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            publication.latest_control.insert(connection, revision);
            revision
        };
        let mut projected = self
            .project_connection(
                record.clone(),
                ProjectionEvidence::LastKnown,
                revision,
                None,
            )
            .await?;
        #[cfg(test)]
        self.hold_test_gate(&self.status_reply_gate).await;
        let (published_result, retired) = {
            let mut publication = self.lock_status_publication();
            if publication.latest_control.get(&connection) != Some(&revision)
                || self.published_account_key() != Some(account_key)
            {
                drop(publication);
                drop(projected);
                return Ok(());
            }
            let current = self
                .status
                .borrow()
                .connections
                .iter()
                .find(|status| status.connection_id == *connection.as_uuid())
                .cloned();
            let cached = publication
                .evidence
                .get(&connection)
                .filter(|cached| cached_for_account(cached, Some(account_key)))
                .cloned();
            let mut retired = RetiredReaders::empty();
            if let Some(cached) = cached.as_ref() {
                // Each measurement family keeps its own read order. A control
                // may have captured old counters before re-reading a cache
                // whose residency revision advanced; that newer revision must
                // not make the old counters overwrite a newer conflict count.
                let aggregates_are_newer = projected.cached_aggregates_are_newer(cached);
                let measurement_is_newer =
                    cached.measurement_revision > projected.evidence.measurement_revision;
                let visibility_is_newer = projected.cached_visibility_is_newer(cached);
                if aggregates_are_newer {
                    projected.retain_cached_aggregates(cached);
                }
                if measurement_is_newer {
                    projected.retain_cached_residency(cached, current.as_ref());
                }
                if visibility_is_newer {
                    projected.retain_cached_visibility(cached);
                }
                if aggregates_are_newer || measurement_is_newer {
                    retire_cached_reader(&mut projected.evidence, &mut retired);
                    projected.evidence.aggregate_reader = cached.aggregate_reader.clone();
                }
                projected.aggregates_complete = projected.evidence.aggregates.is_some();
                projected.residency_known = projected.evidence.residency.is_some();
            }
            let mut control = PublishedControl {
                counts_current: false,
                ..projected.as_control(revision)
            };
            if let Some(cached) = cached.as_ref().and_then(CachedConnection::as_control) {
                overlay_observation_evidence(&mut control, &cached);
            }
            if let Some(published) = publication.published_control.get(&connection) {
                overlay_observation_evidence(&mut control, published);
            }
            let (status, evidence) = projected.merge_control_with_evidence(control.clone());
            let mut connections = self.status.borrow().connections.clone();
            if let Some(existing) = connections
                .iter_mut()
                .find(|existing| existing.connection_id == status.connection_id)
            {
                *existing = status.clone();
            } else {
                connections.push(status);
            }
            let published_revision = self
                .status_revision
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            insert_cached_evidence(&mut publication, connection, evidence, &mut retired);
            let published_result = self.publish_connections(connections);
            if published_result.is_ok() {
                // Even a display no-op is a committed control barrier: an older
                // scan must not resurrect pre-transition durable evidence.
                publication.published_control.insert(
                    connection,
                    PublishedControl {
                        revision: published_revision,
                        ..control
                    },
                );
            }
            (published_result, retired)
        };
        retired.close().await;
        published_result
    }

    #[cfg(test)]
    pub(crate) fn set_residency_for_test(
        &self,
        connection: ConnectionId,
        online_only_files: u32,
        partial_files: u32,
        local_bytes: u64,
        measured_at: &str,
    ) {
        let hydration = if partial_files > 0 {
            wire::HydrationState::Partial
        } else if online_only_files > 0 {
            wire::HydrationState::OnlineOnly
        } else {
            wire::HydrationState::Full
        };
        let mut publication = self.lock_status_publication();
        let account_key = publication.account_identity;
        let cached = publication
            .evidence
            .entry(connection)
            .or_insert_with(|| CachedConnection {
                account_key,
                ..CachedConnection::default()
            });
        if cached.account_key.is_none() {
            cached.account_key = account_key;
        }
        cached.residency = Some(ResidencyMeasurement {
            disk: Residency {
                online_only_files,
                partial_files,
                local_bytes,
            },
            measured_at: measured_at.to_owned(),
        });
        self.status.send_if_modified(|snapshot| {
            let Some(status) = snapshot
                .connections
                .iter_mut()
                .find(|status| status.connection_id == *connection.as_uuid())
            else {
                return false;
            };
            status.online_only_files = online_only_files;
            status.local_bytes = local_bytes;
            status.hydration = hydration;
            status.updated_at = measured_at.to_owned();
            true
        });
    }

    pub(crate) async fn replay_pending_controls(
        &self,
        identity: Option<hfdrive_core::ids::AccountKey>,
    ) {
        let Some(identity) = identity else {
            return;
        };
        let pending = self
            .lock_status_publication()
            .pending_controls
            .remove(&identity)
            .unwrap_or_default();
        for record in pending {
            if let Err(error) = self.publish_connection_control(record.clone()).await {
                tracing::warn!(%error, connection = %record.connection_id,
                    "committed control-state replay failed");
                let mut publication = self.lock_status_publication();
                if self
                    .active_profile()
                    .is_some_and(|profile| profile.account_key == identity)
                {
                    publication
                        .pending_controls
                        .entry(identity)
                        .or_default()
                        .push(record);
                }
            }
        }
    }

    /// The caller holds `status_publication`; account publications use the
    /// same lock and update a disjoint field of the same watch snapshot.
    fn publish_connections(
        &self,
        connections: Vec<wire::ConnectionStatus>,
    ) -> Result<(), wire::ProtocolError> {
        let mut exhausted = false;
        self.status.send_if_modified(|snapshot| {
            if snapshot.connections == connections {
                return false;
            }
            let Some(sequence) = snapshot.sequence.checked_add(1) else {
                exhausted = true;
                return false;
            };
            snapshot.sequence = sequence;
            snapshot.connections = connections;
            true
        });
        if exhausted {
            Err(crate::operations::internal())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    async fn gate_count_read<F: Future>(&self, read: F) -> F::Output {
        tokio::pin!(read);
        let gate = self
            .status_counts_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some((reached, resume)) = gate else {
            return read.await;
        };
        // Poll once so the query has actually been submitted to its isolated
        // worker before the test admits a concurrent control transition.
        let initial = {
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            Future::poll(read.as_mut(), &mut context)
        };
        let _ = reached.send(());
        let _ = resume.await;
        match initial {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => read.await,
        }
    }

    async fn project_connection(
        &self,
        record: hfdrive_state::ConnectionRecord,
        evidence: ProjectionEvidence,
        revision: u64,
        aggregate_reader: Option<&Arc<AggregateReader>>,
    ) -> Result<ProjectedConnection, wire::ProtocolError> {
        let connection = record.connection_id;
        let account = self
            .state
            .open_account(record.account_key)
            .await
            .map_err(crate::operations::state_error)?;
        let aggregate_account = aggregate_reader.map_or(&account, |reader| &reader.account);
        // A health sample is valid only for the transition revision captured
        // before it. The fence is read again after the durable evidence gate;
        // a commit or rollback in between forces health and pause intent to be
        // recomputed instead of publishing tentative running health.
        let mut health_resume_revision = {
            let publication = self.lock_status_publication();
            publication
                .evidence
                .get(&connection)
                .filter(|cached| cached_for_account(cached, Some(record.account_key)))
                .map_or(0, |cached| cached.resume_revision)
        };
        let mut health = match &self.engine {
            Some(engine) => engine.health(connection).await.ok(),
            None => None,
        };
        let mut durable_pause = account
            .settings(format!("connection/{connection}/paused"))
            .await
            .map_err(crate::operations::state_error)?;
        let mut durable_paused = durable_pause
            .as_ref()
            .is_some_and(|row| row.value_json.as_bool() == Some(true));
        let previous = match evidence {
            ProjectionEvidence::Scan => None,
            ProjectionEvidence::LastKnown => self
                .status
                .borrow()
                .connections
                .iter()
                .find(|status| status.connection_id == *connection.as_uuid())
                .cloned(),
        };
        let mut cached = {
            let publication = self.lock_status_publication();
            publication
                .evidence
                .get(&connection)
                .filter(|cached| cached_for_account(cached, Some(record.account_key)))
                .cloned()
                .unwrap_or_default()
        };
        let (counts, storage, aggregates) = match evidence {
            ProjectionEvidence::Scan => {
                let observed = aggregate_account.observed_aggregate_counts(connection);
                #[cfg(test)]
                let observed = self
                    .gate_count_read(observed)
                    .await
                    .map_err(crate::operations::state_error);
                #[cfg(not(test))]
                let observed = observed.await.map_err(crate::operations::state_error);
                #[cfg(test)]
                let observed = if self
                    .status_counts_failure
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                    == Some(&connection)
                {
                    Err(error(
                        wire::ProtocolErrorCode::Internal,
                        "injected aggregate count failure",
                    ))
                } else {
                    observed
                };
                let (counts, storage, observation_revision) = observed?;
                #[cfg(test)]
                hold_observation_reply(&AGGREGATE_OBSERVATION_GATE, connection).await;
                let aggregates = Aggregates {
                    counts,
                    storage,
                    observation_revision,
                };
                (aggregates.counts, aggregates.storage, Some(aggregates))
            }
            ProjectionEvidence::LastKnown => {
                // Committed controls never wait for aggregate database reads.
                // Reuse only completed cached aggregates; display values from
                // an unknown cold-control row do not become completed evidence.
                let aggregates = cached.aggregates;
                let counts = aggregates
                    .map(|aggregates| aggregates.counts)
                    .or_else(|| {
                        previous
                            .as_ref()
                            .map(|status| hfdrive_state::ConnectionWorkCounts {
                                pending_files: status.pending_files,
                                dirty_files: status.dirty_files,
                                conflict_files: status.conflict_files,
                            })
                    })
                    .unwrap_or_default();
                let storage = aggregates
                    .map(|aggregates| aggregates.storage)
                    .or_else(|| {
                        previous
                            .as_ref()
                            .map(|status| hfdrive_state::ConnectionStorageCounts {
                                pending_upload_bytes: status.pending_upload_bytes,
                                pinned_files: status.pinned_files,
                                pin_requests: match status.pin {
                                    wire::PinState::Unpinned => 0,
                                    wire::PinState::Partial => {
                                        status.pinned_files.saturating_add(1)
                                    }
                                    wire::PinState::Pinned => status.pinned_files,
                                },
                            })
                    })
                    .unwrap_or_default();
                (counts, storage, aggregates)
            }
        };
        let aggregates_complete = aggregates.is_some();
        let observed = account
            .status_evidence(connection)
            .await
            .map_err(crate::operations::state_error)?;
        // One SQLite statement supplies baseline and epoch; the database worker
        // stamps that observation before its reply can be asynchronously delayed.
        let baseline_observation_revision = observed.observation_revision;
        #[cfg(test)]
        self.hold_test_gate(&self.reservation_gate).await;
        cached = {
            let publication = self.lock_status_publication();
            publication
                .evidence
                .get(&connection)
                .filter(|cached| cached_for_account(cached, Some(record.account_key)))
                .cloned()
                .unwrap_or_default()
        };
        while cached.resume_revision != health_resume_revision {
            health_resume_revision = cached.resume_revision;
            health = match &self.engine {
                Some(engine) => engine.health(connection).await.ok(),
                None => None,
            };
            durable_pause = account
                .settings(format!("connection/{connection}/paused"))
                .await
                .map_err(crate::operations::state_error)?;
            durable_paused = durable_pause
                .as_ref()
                .is_some_and(|row| row.value_json.as_bool() == Some(true));
            cached = {
                let publication = self.lock_status_publication();
                publication
                    .evidence
                    .get(&connection)
                    .filter(|cached| cached_for_account(cached, Some(record.account_key)))
                    .cloned()
                    .unwrap_or_default()
            };
        }
        let runtime_paused = health.as_ref().is_some_and(|health| health.paused);
        let paused = durable_paused || runtime_paused || cached.resume_in_flight;
        let mut next_evidence = cached.clone();
        next_evidence.account_key = Some(record.account_key);
        next_evidence.presence_revision = revision;
        // Every projection stamps its control decision — including a
        // missing-root scan and a LastKnown control — and never lowers a
        // newer decision fence it merely carried into this merge.
        next_evidence.decision_revision = next_evidence.decision_revision.max(revision);
        next_evidence.counts_current = matches!(evidence, ProjectionEvidence::Scan);
        next_evidence.aggregates = aggregates;
        if let Some(reader) = aggregate_reader {
            next_evidence.aggregate_reader = Some(reader.clone());
        }
        let baseline = observed.baseline;
        let scan = observed.scan;
        next_evidence.baseline_observation_revision = baseline_observation_revision;
        next_evidence.observed_generation = scan.as_ref().map(|state| state.scan_epoch);
        let (measurement, root_available, root_observation_revision) = match evidence {
            ProjectionEvidence::Scan => {
                #[cfg(test)]
                {
                    self.status_scan_count.fetch_add(1, Ordering::AcqRel);
                    let gate = self
                        .status_scan_gate
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take();
                    if let Some((reached, resume)) = gate {
                        let _ = reached.send(());
                        let _ = resume.await;
                    }
                    if self
                        .status_scan_failure
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|root| root == &record.root_path)
                    {
                        return Err(error(
                            wire::ProtocolErrorCode::LocalRootInvalid,
                            "The local residency scan is incomplete",
                        ));
                    }
                }
                let observed = residency(&record.root_path).await?;
                let root_observation_revision = observed.root_observation_revision;
                match observed.disk {
                    Some(disk) => {
                        next_evidence.measurement_revision = revision;
                        (
                            Some(ResidencyMeasurement {
                                disk,
                                measured_at: display_now(),
                            }),
                            true,
                            root_observation_revision,
                        )
                    }
                    // Root availability is an observation, not a new residency
                    // measurement. Preserve both the completed bytes and the
                    // revision of the scan that actually measured them.
                    None => (cached.residency.clone(), false, root_observation_revision),
                }
            }
            ProjectionEvidence::LastKnown => {
                // Availability is only a live metadata query. Residency comes
                // exclusively from a completed scan, never reconstructed from
                // an Offline/OnlineOnly display row. Stamp on the blocking
                // thread itself so async scheduling cannot reorder the read.
                let root = record.root_path.clone();
                let (root_available, root_observation_revision) =
                    tokio::task::spawn_blocking(move || observe_root(&root))
                        .await
                        .map_err(|_| crate::operations::internal())?;
                (
                    cached.residency.clone(),
                    root_available,
                    root_observation_revision,
                )
            }
        };
        #[cfg(test)]
        self.hold_test_gate(&self.admission_gate).await;
        next_evidence.root_observation_revision = root_observation_revision;
        next_evidence.root_available = Some(root_available);
        next_evidence.residency = measurement.clone();
        let (disk, residency_known, measured_at) = match measurement {
            Some(measurement) => (measurement.disk, true, measurement.measured_at),
            None => (Residency::default(), false, String::new()),
        };
        let (setup, visibility_observation_revision) = self
            .state
            .observed_setup_by_connection(connection)
            .await
            .map_err(crate::operations::state_error)?;
        #[cfg(test)]
        hold_observation_reply(&VISIBILITY_OBSERVATION_GATE, connection).await;
        let reviewed_visibility = reviewed_visibility(&record, setup.as_ref());
        // Visibility has no Unknown wire variant. Public is the conservative
        // display fallback and is always accompanied by an explicit error;
        // most importantly, unknown evidence is never presented as Private.
        let visibility = reviewed_visibility.unwrap_or(wire::Visibility::Public);
        let capability = capability_for(&record, paused, setup.as_ref());
        // The exact manual removal instructions still awaiting settlement are
        // re-read from the durable pending transitions on every projection:
        // they survive restart and disappear only when a direct observation
        // settles the transition.
        let (manual, manual_observation_revision) =
            observed_manual_removal_instructions(&account, connection).await?;
        // Durable counts are the authoritative work evidence; live health
        // contributes runtime liveness, its recorded work error and the watch
        // outcome. A stale snapshot is never projected as zeroed work and a
        // missing, cancelled or finished runtime is never projected as
        // synchronized.
        let decision = ProjectionDecision {
            runtime: health
                .as_ref()
                .map_or(RuntimeState::Missing, |health| health.runtime),
            paused,
            capability,
            baseline: baseline.clone(),
            watch: health.as_ref().and_then(|health| health.watch_error),
            work_error: health.as_ref().and_then(|health| health.last_error.clone()),
            manual: manual.clone(),
            manual_observation_revision,
        };
        let unavailable_projection = with_work_diagnostics(
            Projection::offline(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "The local folder or volume is unavailable; restore it to resume synchronization",
            ),
            decision.work_error.as_ref(),
            decision.watch,
        );
        let projection = if root_available {
            decision.project(WorkCounts {
                pending_files: counts.pending_files,
                dirty_files: counts.dirty_files,
                conflict_files: counts.conflict_files,
                complete: aggregates_complete,
                // A control transition retains measurements for display but
                // cannot prove that paused or newly observed work is unchanged.
                current: matches!(evidence, ProjectionEvidence::Scan),
            })
        } else {
            with_manual_instructions(unavailable_projection.clone(), &manual)
        };
        next_evidence.decision = Some(decision.clone());
        next_evidence.capability = Some(capability);
        next_evidence.unavailable_projection = Some(unavailable_projection.clone());
        next_evidence.visibility = reviewed_visibility;
        next_evidence.visibility_observation_revision = visibility_observation_revision;
        let state = projection.state;
        let mut last_error = projection.last_error.clone();
        // The counter caveat is appended exactly once: a projection that
        // already carries it (the cold-resume pending-discovery projection)
        // must not show it twice.
        if !aggregates_complete
            && !last_error
                .as_ref()
                .is_some_and(|error| error.message.contains(COUNTS_EVIDENCE))
        {
            add_evidence_error(&mut last_error, COUNTS_EVIDENCE);
        }
        if !residency_known {
            add_evidence_error(&mut last_error, RESIDENCY_EVIDENCE);
        }
        if reviewed_visibility.is_none() {
            add_evidence_error(&mut last_error, VISIBILITY_EVIDENCE);
        }
        let pin = if storage.pin_requests == 0 {
            wire::PinState::Unpinned
        } else if storage.pinned_files < storage.pin_requests {
            wire::PinState::Partial
        } else {
            wire::PinState::Pinned
        };
        let hydration = if !residency_known {
            wire::HydrationState::OnlineOnly
        } else if disk.partial_files > 0 {
            wire::HydrationState::Partial
        } else if disk.online_only_files > 0 {
            wire::HydrationState::OnlineOnly
        } else {
            wire::HydrationState::Full
        };
        let scheduler = self.scheduler.stats();
        Ok(ProjectedConnection {
            status: wire::ConnectionStatus {
                connection_id: *connection.as_uuid(),
                workspace_id: *record.binding.workspace_id.as_uuid(),
                owner: wire::Owner {
                    owner_kind: match record.binding.bucket.owner_kind {
                        OwnerKind::Personal => wire::OwnerKind::Personal,
                        OwnerKind::Organization => wire::OwnerKind::Organization,
                    },
                    owner_id: record.binding.bucket.owner_id.as_str().to_owned(),
                    namespace: Some(record.binding.bucket.owner_namespace.as_str().to_owned()),
                    display_name: record.binding.bucket.owner_namespace.as_str().to_owned(),
                    role: None,
                    restrictions: Vec::new(),
                    can_create: false,
                },
                bucket: wire::Bucket {
                    bucket_id: record.binding.bucket.bucket_id.as_str().to_owned(),
                    name: record.binding.bucket.bucket_name.as_str().to_owned(),
                    namespace: record.binding.bucket.owner_namespace.as_str().to_owned(),
                    visibility,
                },
                root_path: record
                    .root_path
                    .to_str()
                    .ok_or_else(|| {
                        error(
                            wire::ProtocolErrorCode::LocalRootInvalid,
                            "The local root is not valid UTF-8",
                        )
                    })?
                    .to_owned(),
                mode: match record.mode {
                    hfdrive_state::ConnectionMode::ReadOnly => wire::ConnectionMode::ReadOnly,
                    hfdrive_state::ConnectionMode::Writable => wire::ConnectionMode::Writable,
                },
                capability,
                state,
                pin,
                hydration,
                observed_commit: baseline.observed_commit.map(|id| *id.as_uuid()),
                published_commit: baseline.published_commit.map(|id| *id.as_uuid()),
                applied_commit: baseline.applied_commit.map(|id| *id.as_uuid()),
                observed_generation: scan.as_ref().map(|state| state.scan_epoch),
                pending_files: counts.pending_files,
                dirty_files: counts.dirty_files,
                conflict_files: counts.conflict_files,
                online_only_files: disk.online_only_files,
                pinned_files: storage.pinned_files,
                pending_upload_bytes: storage.pending_upload_bytes,
                local_bytes: disk.local_bytes,
                staging_used_bytes: scheduler.staging_used_bytes,
                range_cache_used_bytes: scheduler.range_cache_used_bytes,
                transfer_memory_used_bytes: scheduler.transfer_memory_used_bytes,
                last_error,
                updated_at: measured_at,
            },
            evidence: next_evidence,
            decision,
            projection: unavailable_projection,
            root_available,
            root_observation_revision,
            baseline_observation_revision,
            counts_current: matches!(evidence, ProjectionEvidence::Scan),
            aggregates_complete,
            residency_known,
        })
    }
}

/// Overlays only observation evidence from another projection. The decision
/// itself remains with the newest control/scan; root, baseline and manual
/// transitions have their own read order and may come from different operations.
fn overlay_observation_evidence(control: &mut PublishedControl, candidate: &PublishedControl) {
    if candidate.root_observation_revision > control.root_observation_revision {
        control.root_observation_revision = candidate.root_observation_revision;
        control.root_available = candidate.root_available;
        control.unavailable_projection = candidate.unavailable_projection.clone();
    }
    if candidate.baseline_observation_revision > control.baseline_observation_revision {
        control.baseline_observation_revision = candidate.baseline_observation_revision;
        control.observed_generation = candidate.observed_generation;
        control.decision.baseline = candidate.decision.baseline.clone();
    }
    if candidate.decision.manual_observation_revision > control.decision.manual_observation_revision
    {
        control.decision.manual_observation_revision =
            candidate.decision.manual_observation_revision;
        control.decision.manual = candidate.decision.manual.clone();
    }
}

/// Merges one completed collection barrier without letting its older work
/// overwrite a newer per-connection measurement. `current` is the published
/// row set at merge time; for a single-connection scan it contains at most
/// that connection, while a full scan supplies the whole account snapshot.
/// `authoritative_inventory` also fences cached/in-flight connections with no
/// displayed row, and every tombstone retires its reader outside the lock.
fn merge_scanned_connections(
    publication: &mut StatusPublication,
    revision: u64,
    current: &[wire::ConnectionStatus],
    scanned: Vec<(ConnectionId, ProjectedConnection)>,
    authoritative_inventory: bool,
    retired: &mut RetiredReaders,
) -> Vec<wire::ConnectionStatus> {
    let account = publication.account_identity;
    merge_scanned_connections_for_account(
        publication,
        account,
        revision,
        current,
        scanned,
        authoritative_inventory,
        retired,
    )
}

fn merge_scanned_connections_for_account(
    publication: &mut StatusPublication,
    account: Option<AccountKey>,
    revision: u64,
    current: &[wire::ConnectionStatus],
    scanned: Vec<(ConnectionId, ProjectedConnection)>,
    authoritative_inventory: bool,
    retired: &mut RetiredReaders,
) -> Vec<wire::ConnectionStatus> {
    let scanned_ids = scanned
        .iter()
        .map(|(connection, _)| *connection)
        .collect::<std::collections::HashSet<_>>();
    let mut merged = Vec::with_capacity(scanned.len());
    for (connection, mut projected) in scanned {
        let cached = publication
            .evidence
            .get(&connection)
            .filter(|cached| cached_for_account(cached, account))
            .cloned();
        let published = publication
            .published_control
            .get(&connection)
            .filter(|published| published.revision > revision)
            .cloned();
        if cached.as_ref().is_some_and(|cached| {
            cached.inventory_revision > revision
                && cached.presence_revision <= cached.inventory_revision
                && cached.decision_fence_revision() <= cached.inventory_revision
                && cached.inflight_revision <= revision
                && published
                    .as_ref()
                    .is_none_or(|control| control.revision <= cached.inventory_revision)
                && publication
                    .latest_control
                    .get(&connection)
                    .is_none_or(|latest| *latest <= cached.inventory_revision)
        }) {
            // Removal won over this older scan, including when no row was ever
            // published for the connection. Its cold reader may be the last
            // owner, so move it out before the projection is dropped.
            retire_cached_reader(&mut projected.evidence, retired);
            publication.latest_control.remove(&connection);
            publication.published_control.remove(&connection);
            continue;
        }
        let current_row = current
            .iter()
            .find(|status| status.connection_id == *connection.as_uuid());
        let cached_control = cached.as_ref().and_then(CachedConnection::as_control);
        let cached_is_newer = cached
            .as_ref()
            .is_some_and(|cached| cached.decision_fence_revision() > revision);
        let cached_measurement_is_newer = cached.as_ref().is_some_and(|cached| {
            cached.measurement_revision > projected.evidence.measurement_revision
        });
        if cached_is_newer && cached_control.is_none() && published.is_none() {
            // Preserve the old fence behavior for a cache without structured
            // projection metadata (notably a just-published legacy row).
            if let Some(current) = current_row {
                merged.push(current.clone());
            }
            retire_cached_reader(&mut projected.evidence, retired);
            continue;
        }
        let mut control = match (published.clone(), cached_control.clone()) {
            (Some(published), Some(cached)) => {
                if cached.revision > published.revision {
                    cached
                } else {
                    published
                }
            }
            (Some(published), None) => published,
            (None, Some(cached)) if cached_is_newer => cached,
            _ => projected.as_control(revision),
        };
        // Both candidates can contribute an observation even when neither
        // supplies the decision. This is what makes root/baseline ordering
        // independent of request and watch publication ordering.
        if let Some(published) = published.as_ref() {
            overlay_observation_evidence(&mut control, published);
        }
        if let Some(cached) = cached_control.as_ref() {
            overlay_observation_evidence(&mut control, cached);
        }
        if let Some(cached) = cached.as_ref() {
            let cached_aggregates_are_newer = projected.cached_aggregates_are_newer(cached);
            let cached_visibility_is_newer = projected.cached_visibility_is_newer(cached);
            if cached_aggregates_are_newer {
                projected.retain_cached_aggregates(cached);
            }
            if cached_measurement_is_newer {
                projected.retain_cached_residency(cached, current_row);
            }
            if cached_visibility_is_newer {
                projected.retain_cached_visibility(cached);
            }
            if cached_aggregates_are_newer || cached_measurement_is_newer {
                // A discarded cold scan can own a reader absent from every
                // cache retirement list. Move that reader to the deferred
                // close set before replacing its evidence under the lock.
                retire_cached_reader(&mut projected.evidence, retired);
                projected.evidence.aggregate_reader = cached.aggregate_reader.clone();
            }
            projected.aggregates_complete = projected.evidence.aggregates.is_some();
            projected.residency_known = projected.evidence.residency.is_some();
        }
        let (status, mut evidence) = projected.merge_control_with_evidence(control);
        evidence.presence_revision = evidence.presence_revision.max(revision);
        evidence.account_key = evidence.account_key.or(account);
        evidence.inflight_revision = cached.as_ref().map_or(0, |cached| {
            if cached.inflight_revision > revision {
                cached.inflight_revision
            } else {
                0
            }
        });
        insert_cached_evidence(publication, connection, evidence, retired);
        merged.push(status);
    }

    // Include cache-only registrations in the authoritative inventory. A row
    // is not required to prove that an older in-flight request was unlinked.
    let mut known = std::collections::HashSet::new();
    for row in current {
        if let Ok(connection) = ConnectionId::from_uuid(row.connection_id) {
            known.insert(connection);
        }
    }
    for (connection, cached) in &publication.evidence {
        if cached_for_account(cached, account) {
            known.insert(*connection);
        }
    }
    // A cold control has registered its identity but may not have projected
    // any cache evidence or display row yet. The inventory must still fence it.
    known.extend(publication.latest_control.keys().copied());
    for connection in known {
        if scanned_ids.contains(&connection)
            || merged
                .iter()
                .any(|status| status.connection_id == *connection.as_uuid())
        {
            continue;
        }
        let row = current
            .iter()
            .find(|status| status.connection_id == *connection.as_uuid());
        let cached = publication
            .evidence
            .get(&connection)
            .filter(|cached| cached_for_account(cached, account))
            .cloned();
        let controlled = publication
            .published_control
            .get(&connection)
            .is_some_and(|published| published.revision > revision)
            || publication
                .latest_control
                .get(&connection)
                .is_some_and(|latest| *latest > revision);
        let decided = cached
            .as_ref()
            .is_some_and(|cached| cached.decision_fence_revision() > revision);
        let present = cached
            .as_ref()
            .is_some_and(|cached| cached.presence_revision > revision);
        let inflight = cached
            .as_ref()
            .is_some_and(|cached| cached.inflight_revision > revision);
        if controlled || decided || present || inflight {
            if let Some(row) = row {
                merged.push(row.clone());
            }
            continue;
        }
        if authoritative_inventory {
            // A full reconciliation proved this exact connection absent. Keep
            // only revision fences, not its old display or residency evidence.
            if let Some(existing) = publication.evidence.get_mut(&connection) {
                retire_cached_reader(existing, retired);
            }
            let account_key =
                account.or_else(|| cached.as_ref().and_then(|cached| cached.account_key));
            publication.evidence.insert(
                connection,
                CachedConnection {
                    account_key,
                    decision_revision: revision,
                    measurement_revision: revision,
                    inventory_revision: revision,
                    ..CachedConnection::default()
                },
            );
            publication.published_control.remove(&connection);
            publication.latest_control.remove(&connection);
        }
    }
    merged
}

struct CollectionLeader<'a> {
    provider: &'a Provider,
    revision: u64,
    generation: u64,
    completed: bool,
}

impl CollectionLeader<'_> {
    fn complete(mut self, result: Result<FullStatusSnapshot, wire::ProtocolError>) {
        let mut collection = self
            .provider
            .status_collection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if collection
            .flights
            .get(&self.generation)
            .is_some_and(|flight| flight.revision == self.revision)
        {
            if let Some(flight) = collection.flights.get(&self.generation) {
                flight.result.send_replace(Some(result));
            }
            collection.flights.remove(&self.generation);
        }
        self.completed = true;
    }
}

impl Drop for CollectionLeader<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut collection = self
            .provider
            .status_collection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if collection
            .flights
            .get(&self.generation)
            .is_some_and(|flight| flight.revision == self.revision)
        {
            collection.flights.remove(&self.generation);
        }
    }
}

fn reviewed_visibility(
    record: &hfdrive_state::ConnectionRecord,
    setup: Option<&hfdrive_state::SetupRecord>,
) -> Option<wire::Visibility> {
    fn parse(value: Option<&serde_json::Value>) -> Option<wire::Visibility> {
        match value.and_then(serde_json::Value::as_str) {
            Some("private") => Some(wire::Visibility::Private),
            Some("public") => Some(wire::Visibility::Public),
            _ => None,
        }
    }
    let reviewed = setup
        .filter(|setup| setup.account_key == record.account_key && setup.binding == record.binding)
        .and_then(|setup| setup.preview_json.as_ref())
        .and_then(|preview| parse(preview.get("visibility")));
    // A re-review is newer than the connection's original config. Only that
    // same binding's verified preview supersedes it; unrelated setup evidence
    // never changes this row's visibility.
    reviewed.or_else(|| parse(record.config_json.get("visibility")))
}

fn capability_for(
    record: &hfdrive_state::ConnectionRecord,
    paused: bool,
    setup: Option<&hfdrive_state::SetupRecord>,
) -> wire::CapabilityState {
    if record.mode == hfdrive_state::ConnectionMode::ReadOnly {
        return wire::CapabilityState::ReadOnly;
    }
    if paused {
        return wire::CapabilityState::WriteSyncPaused;
    }
    let Some(setup) = setup else {
        return wire::CapabilityState::StorageSetupRequired;
    };
    let Some(evidence) = setup.probe_evidence_json.as_ref() else {
        return wire::CapabilityState::StorageSetupRequired;
    };
    let checks = evidence.get("checks").and_then(serde_json::Value::as_array);
    let capabilities = evidence.get("capabilities");
    let proven = record.s3_ref.is_some()
        && checks.is_some_and(|checks| {
            !checks.is_empty()
                && checks.iter().all(|check| {
                    check.get("outcome").and_then(serde_json::Value::as_str) == Some("passed")
                })
        })
        && capabilities.is_some_and(|capabilities| {
            [
                "native_write",
                "xet_upload",
                "xet_range",
                "s3_read",
                "conditional_create",
                "conditional_replace",
                "strong_etag",
            ]
            .iter()
            .all(|key| capabilities.get(*key).and_then(serde_json::Value::as_bool) == Some(true))
        });
    if proven {
        wire::CapabilityState::Writable
    } else {
        wire::CapabilityState::StorageSetupRequired
    }
}

#[derive(Clone, Copy)]
struct Aggregates {
    counts: hfdrive_state::ConnectionWorkCounts,
    storage: hfdrive_state::ConnectionStorageCounts,
    /// Orders this exact pair of counter snapshots independently of residency
    /// and request publication. The values and revision are never separated.
    observation_revision: u64,
}

/// Durable work evidence for the projection decision. `complete` also covers
/// the companion storage-count read: a failed aggregate read must not turn
/// last-known zeroes into a fresh UpToDate projection.
#[derive(Clone, Copy)]
struct WorkCounts {
    pending_files: u32,
    dirty_files: u32,
    conflict_files: u32,
    complete: bool,
    /// True only for a new scan, not for counters retained across a control
    /// transition. Display counters may be complete but still not current.
    current: bool,
}

/// The projected display state plus its nonsecret actionable explanation.
#[derive(Clone)]
struct Projection {
    state: wire::ConnectionState,
    last_error: Option<wire::ErrorObject>,
}

impl Projection {
    fn state(state: wire::ConnectionState) -> Self {
        Self {
            state,
            last_error: None,
        }
    }

    fn offline(code: wire::ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            state: wire::ConnectionState::Offline,
            last_error: Some(wire::ErrorObject {
                code,
                message: message.into(),
                retry_after_ms: None,
            }),
        }
    }
}

const COUNTS_EVIDENCE: &str = "Connection control state is current; work or storage counters are not yet known or retain their last completed values";
const RESIDENCY_EVIDENCE: &str = "Connection evidence has not been collected; the control state is current and residency metrics are not yet known";
const VISIBILITY_EVIDENCE: &str =
    "bucket visibility is unknown; public is a conservative fallback, not verified private storage";

/// Incomplete evidence is retryable and must remain visible even when runtime
/// health already has an explanation. Append it without replacing the primary
/// work error's code; only an evidence-only projection uses Busy.
fn add_evidence_error(last_error: &mut Option<wire::ErrorObject>, evidence: &str) {
    if let Some(existing) = last_error {
        existing.message.push_str("; ");
        existing.message.push_str(evidence);
    } else {
        *last_error = Some(wire::ErrorObject {
            code: wire::ProtocolErrorCode::Busy,
            message: evidence.to_owned(),
            retry_after_ms: None,
        });
    }
}

/// Keeps the standing health error and durable-watch failures visible even
/// when conflict, pending, pause, capability, or root state supplies the
/// primary projection. Recorded failures project first and keep their codes —
/// a work failure's failure code, a durable watch failure's own — and the
/// pending evidence of an unstarted inventory is appended last as secondary
/// evidence, so it never displaces a real failure's code.
fn with_work_diagnostics(
    mut projection: Projection,
    work_error: Option<&HealthError>,
    watch: Option<WatchFailure>,
) -> Projection {
    if let Some(error) = work_error.filter(|error| error.is_failure()) {
        if projection.last_error.is_none() {
            projection.last_error = Some(wire::ErrorObject {
                code: wire::ProtocolErrorCode::Timeout,
                message: error.message().to_owned(),
                retry_after_ms: None,
            });
        } else {
            add_evidence_error(&mut projection.last_error, error.message());
        }
    }
    if matches!(watch, Some(WatchFailure::Persistence)) {
        if projection.last_error.is_none() {
            projection.last_error = Some(wire::ErrorObject {
                code: wire::ProtocolErrorCode::Internal,
                message: WatchFailure::Persistence.describe().to_owned(),
                retry_after_ms: None,
            });
        } else {
            add_evidence_error(
                &mut projection.last_error,
                WatchFailure::Persistence.describe(),
            );
        }
    }
    if let Some(error) = work_error.filter(|error| !error.is_failure()) {
        if projection.last_error.is_none() {
            projection.last_error = Some(wire::ErrorObject {
                code: wire::ProtocolErrorCode::Busy,
                message: error.message().to_owned(),
                retry_after_ms: None,
            });
        } else {
            add_evidence_error(&mut projection.last_error, error.message());
        }
    }
    projection
}

/// The bound on instructions projected into one status message.
const MANUAL_INSTRUCTION_LIMIT: u32 = 25;

/// The exact manual removal instructions still awaiting settlement, read from
/// the durable pending transitions of this connection. Each instruction is
/// rendered from its record's structured path and desired state — never from
/// stored prose — so a valid long Unicode path renders in full and overflows
/// no record bound. They are re-read on every projection — so they survive
/// restart — and disappear exactly when the transition settles.
#[cfg(test)]
type ObservationGate = (
    ConnectionId,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[cfg(test)]
static MANUAL_OBSERVATION_GATE: std::sync::Mutex<Option<ObservationGate>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static AGGREGATE_OBSERVATION_GATE: std::sync::Mutex<Option<ObservationGate>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
static VISIBILITY_OBSERVATION_GATE: std::sync::Mutex<Option<ObservationGate>> =
    std::sync::Mutex::new(None);

/// Holds delivery after the state worker has read and stamped an observation.
/// The regression can therefore prove that a delayed old reply cannot acquire
/// a newer order than a subsequent read.
#[cfg(test)]
async fn hold_observation_reply(
    gate: &std::sync::Mutex<Option<ObservationGate>>,
    connection: ConnectionId,
) {
    let gate = {
        let mut gate = gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if gate
            .as_ref()
            .is_some_and(|(gated, _, _)| *gated == connection)
        {
            gate.take()
        } else {
            None
        }
    };
    if let Some((_, reached, release)) = gate {
        let _ = reached.send(());
        let _ = release.await;
    }
}

async fn observed_manual_removal_instructions(
    account: &hfdrive_state::AccountStore,
    connection: ConnectionId,
) -> Result<(Vec<String>, u64), wire::ProtocolError> {
    // SQLite filters settled/automatic rows and applies both the durable order
    // and the user-visible bound. The worker stamps the rows in the same job,
    // before an asynchronously delayed reply can reorder the observation.
    let (rows, observation_revision) = account
        .observed_pending_manual_path_agreements(connection, MANUAL_INSTRUCTION_LIMIT)
        .await
        .map_err(crate::operations::state_error)?;
    #[cfg(test)]
    hold_observation_reply(&MANUAL_OBSERVATION_GATE, connection).await;
    let instructions = rows
        .into_iter()
        .map(|row| {
            let record = hfdrive_core::path_agreement::from_bytes(row.row.record_json.as_bytes())
                .map_err(|_| {
                error(
                    wire::ProtocolErrorCode::Internal,
                    "A durable manual action could not be decoded",
                )
            })?;
            crate::sync::ordinary_work::manual_instruction(&record).ok_or_else(|| {
                error(
                    wire::ProtocolErrorCode::Internal,
                    "A durable manual action is missing",
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((instructions, observation_revision))
}

#[cfg(test)]
async fn manual_removal_instructions(
    account: &hfdrive_state::AccountStore,
    connection: ConnectionId,
) -> Result<Vec<String>, wire::ProtocolError> {
    observed_manual_removal_instructions(account, connection)
        .await
        .map(|(instructions, _)| instructions)
}

/// The exact manual removal instructions stay in user-visible status until a
/// direct observation settles them: a projection that would otherwise read
/// `UpToDate` never does while they exist, and every other projection carries
/// the exact instruction text alongside its own explanation.
fn with_manual_instructions(mut projection: Projection, manual: &[String]) -> Projection {
    if manual.is_empty() {
        return projection;
    }
    let instruction = manual.join("; ");
    if projection.state == wire::ConnectionState::UpToDate {
        return Projection::offline(wire::ProtocolErrorCode::Busy, instruction);
    }
    add_evidence_error(&mut projection.last_error, &instruction);
    projection
}

/// True only when the durable baseline proves reconciliation: an applied
/// commit is known and no newer observed commit is waiting to be absorbed.
/// An initialized-but-quiet connection (no observed commit) is reconciled at
/// its applied commit; an unknown or moved baseline is never presented as a
/// successful sync.
fn baseline_reconciled(baseline: &hfdrive_state::PublicationBaseline) -> bool {
    match (baseline.observed_commit, baseline.applied_commit) {
        (_, None) => false,
        (Some(observed), Some(applied)) => observed == applied,
        (None, Some(_)) => true,
    }
}

/// The one status decision, isolated so it is testable without a live runtime.
///
/// Order is the contract: an inactive CFAPI runtime drives nothing and is
/// never synchronized; for an active runtime the existing
/// pause/capability/conflict/pending precedence is preserved; only a proven
/// reconciliation with no recorded work and no unresolved persistence
/// failure projects `UpToDate`. A stream-only watch issue is deliberately not
/// folded in: the independent HEAD poll keeps reconciling and a proven
/// healthy reconciliation is never erased by the event feed's condition.
///
/// The standing health error is projected by its class: a recorded failure
/// keeps the failure path and its code, while the pending evidence of an
/// unstarted inventory never does — it is unknown evidence, gated off
/// `UpToDate`, carried on the legacy `PendingUpload` state with the typed
/// `Busy` inventory-unstarted diagnostic naming it (surfaces render "pending
/// discovery" from that evidence), never as a false `Offline`/`Timeout`
/// failure before any listing ran. A recorded durable watch failure always
/// outranks that pending evidence.
fn decide_projection(
    runtime: RuntimeState,
    paused: bool,
    capability: wire::CapabilityState,
    baseline: &hfdrive_state::PublicationBaseline,
    counts: WorkCounts,
    watch: Option<WatchFailure>,
    work_error: Option<&HealthError>,
) -> Projection {
    if !runtime.is_active() {
        let code = match runtime {
            RuntimeState::Cancelled => wire::ProtocolErrorCode::Cancelled,
            _ => wire::ProtocolErrorCode::NotFound,
        };
        return with_work_diagnostics(
            Projection::offline(code, runtime.describe()),
            work_error,
            watch,
        );
    }
    if paused {
        // Paused intent is authoritative even with a recorded work error: the
        // consumer must be able to resume. Independent diagnostics stay visible.
        return with_work_diagnostics(
            Projection::state(wire::ConnectionState::WriteSyncPaused),
            work_error,
            watch,
        );
    }
    if work_error.is_some_and(HealthError::is_failure)
        && (!counts.complete || counts.conflict_files == 0)
    {
        // A completed conflict count is more specific, actionable state than a
        // recorded work error. Incomplete counts stay on the error path because
        // their last-known conflict total may be stale.
        return with_work_diagnostics(
            Projection::state(wire::ConnectionState::Offline),
            work_error,
            watch,
        );
    }
    if capability == wire::CapabilityState::StorageSetupRequired {
        return with_work_diagnostics(
            Projection::state(wire::ConnectionState::StorageSetupRequired),
            work_error,
            watch,
        );
    }
    if !counts.complete {
        if matches!(watch, Some(WatchFailure::Persistence)) {
            return Projection::offline(
                wire::ProtocolErrorCode::Internal,
                WatchFailure::Persistence.describe(),
            );
        }
        if let Some(pending) = work_error.filter(|error| !error.is_failure()) {
            // Cold resume or an incomplete walk: no counter read failed — the
            // aggregates are simply not measured yet, or the remote tree is
            // only partially known. Keep the pending-evidence projection and
            // append the counter caveat as secondary evidence.
            let mut last_error = Some(wire::ErrorObject {
                code: wire::ProtocolErrorCode::Busy,
                message: pending.message().to_owned(),
                retry_after_ms: None,
            });
            add_evidence_error(&mut last_error, COUNTS_EVIDENCE);
            return Projection {
                state: wire::ConnectionState::PendingUpload,
                last_error,
            };
        }
        return with_work_diagnostics(
            Projection::offline(
                wire::ProtocolErrorCode::Busy,
                "Connection work or storage counters could not be refreshed; last known aggregates are retained",
            ),
            work_error,
            watch,
        );
    }
    if counts.conflict_files > 0 {
        return with_work_diagnostics(
            Projection::state(wire::ConnectionState::Conflict),
            work_error,
            watch,
        );
    }
    if counts.pending_files > 0 || counts.dirty_files > 0 {
        return with_work_diagnostics(
            Projection::state(wire::ConnectionState::PendingUpload),
            work_error,
            watch,
        );
    }
    if matches!(watch, Some(WatchFailure::Persistence)) {
        // A recorded durable watch failure outranks every pending-evidence
        // projection and keeps its own code.
        return Projection::offline(
            wire::ProtocolErrorCode::Internal,
            WatchFailure::Persistence.describe(),
        );
    }
    if let Some(pending) = work_error.filter(|error| !error.is_failure()) {
        // No remote listing has been observed yet, or the walk is incomplete:
        // the remote tree is unknown, not failed. Keep the legacy
        // `PendingUpload` state and carry the truthful pending message.
        return Projection {
            state: wire::ConnectionState::PendingUpload,
            last_error: Some(wire::ErrorObject {
                code: wire::ProtocolErrorCode::Busy,
                message: pending.message().to_owned(),
                retry_after_ms: None,
            }),
        };
    }
    if !baseline_reconciled(baseline) {
        return with_work_diagnostics(
            Projection::offline(
                wire::ProtocolErrorCode::Busy,
                "synchronization has not been reconciled with the remote yet; local files are preserved and reconnect resumes synchronization",
            ),
            work_error,
            watch,
        );
    }
    if !counts.current {
        return Projection::offline(
            wire::ProtocolErrorCode::Busy,
            "Connection work may have changed since the last completed measurement; refresh it before reporting readiness",
        );
    }
    Projection::state(wire::ConnectionState::UpToDate)
}

#[derive(Clone, Copy, Default)]
struct Residency {
    online_only_files: u32,
    partial_files: u32,
    local_bytes: u64,
}

#[derive(Clone)]
struct ResidencyMeasurement {
    disk: Residency,
    measured_at: String,
}

static ROOT_OBSERVATION_REVISION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
static ROOT_OBSERVATION_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn next_root_observation_revision() -> u64 {
    ROOT_OBSERVATION_REVISION
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1)
}

struct ResidencyObservation {
    disk: Option<Residency>,
    root_observation_revision: u64,
}

async fn residency(root: &std::path::Path) -> Result<ResidencyObservation, wire::ProtocolError> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || scan_residency(&root, || {}))
        .await
        .map_err(|_| crate::operations::internal())?
}

fn observe_root(root: &std::path::Path) -> (bool, u64) {
    observe_root_inner(root, || {})
}

fn observe_root_inner(root: &std::path::Path, after_observation: impl FnOnce()) -> (bool, u64) {
    // The direct metadata observation and its ordering token form one short
    // boundary on the blocking thread. Serializing both across blocking
    // threads prevents an older available result from being stamped after a
    // newer removal. A file or symlink at the root is not an admissible sync
    // directory and cannot resurrect completed residency evidence.
    let _guard = ROOT_OBSERVATION_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let available = std::fs::symlink_metadata(root).is_ok_and(|metadata| metadata.is_dir());
    after_observation();
    (available, next_root_observation_revision())
}

fn scan_root_identity(
    root: &std::path::Path,
) -> Result<Option<hfdrive_windows::filesystem::volume::FileIdentity>, wire::ProtocolError> {
    match hfdrive_windows::filesystem::volume::query_file_state(root) {
        Ok(state) => Ok(Some(state.identity)),
        Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => Ok(None),
        Err(_) => Err(error(
            wire::ProtocolErrorCode::LocalRootInvalid,
            "The local root identity could not be observed",
        )),
    }
}

fn scan_residency(
    root: &std::path::Path,
    after_enumeration: impl FnOnce(),
) -> Result<ResidencyObservation, wire::ProtocolError> {
    // A path is not an identity. Bind the walk to the exact root object so a
    // renamed-away directory replaced at the same path cannot donate its
    // previously enumerated bytes to the replacement.
    let identity_before = scan_root_identity(root)?;
    let mut result = Residency::default();
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut failed = false;
    let report = match hfdrive_windows::filesystem::scan_metadata(
        root,
        &hfdrive_windows::filesystem::ScanBudget::default(),
        &cancel,
        &mut |entry| {
            if entry.is_directory {
                return hfdrive_windows::filesystem::VisitFlow::Continue;
            }
            if entry.identity.may_not_be_materialized() {
                let placeholder = hfdrive_windows::filesystem::volume::placeholder_state(
                    entry.identity.attributes,
                    entry.identity.reparse_tag,
                );
                if placeholder.is_partially_on_disk() {
                    result.partial_files += 1;
                } else {
                    result.online_only_files += 1;
                }
                let absolute = root.join(&entry.relative_path);
                match hfdrive_windows::cfapi::ops::resident_bytes(&absolute, entry.size) {
                    Ok(bytes) => result.local_bytes = result.local_bytes.saturating_add(bytes),
                    Err(error) => {
                        eprintln!(
                            "hfdrive-provider: resident bytes failed {}: {error}",
                            absolute.display()
                        );
                        failed = true;
                        return hfdrive_windows::filesystem::VisitFlow::Stop;
                    }
                }
            } else {
                result.local_bytes = result.local_bytes.saturating_add(entry.size);
            }
            hfdrive_windows::filesystem::VisitFlow::Continue
        },
    ) {
        Ok(report) => report,
        Err(hfdrive_windows::filesystem::FsError::NotFound { .. }) => {
            let (_, root_observation_revision) = observe_root(root);
            return Ok(ResidencyObservation {
                disk: None,
                root_observation_revision,
            });
        }
        Err(_) => {
            return Err(error(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "The local root could not be scanned",
            ));
        }
    };
    tracing::warn!(
        root = %root.display(),
        complete = report.complete,
        failed,
        entries = report.entries,
        denied = report.denied.len(),
        overflow = report.overflow,
        "residency scan summary",
    );
    after_enumeration();
    // Enumeration may have completed before a removal. The final direct
    // observation, not the walk's start/end timestamp, decides availability.
    let (root_available, root_observation_revision) = observe_root(root);
    if !root_available {
        return Ok(ResidencyObservation {
            disk: None,
            root_observation_revision,
        });
    }
    let identity_after = scan_root_identity(root)?;
    let same_root = match (&identity_before, &identity_after) {
        (Some(before), Some(after)) => {
            before.volume_serial_number == after.volume_serial_number
                && before.file_id == after.file_id
        }
        _ => false,
    };
    if !same_root {
        return Ok(ResidencyObservation {
            disk: None,
            root_observation_revision,
        });
    }
    if failed || !report.complete {
        return Err(error(
            wire::ProtocolErrorCode::LocalRootInvalid,
            "The local residency scan is incomplete",
        ));
    }
    Ok(ResidencyObservation {
        disk: Some(result),
        root_observation_revision,
    })
}

fn display_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hfdrive_core::path_agreement::{DesiredState, TransitionKind};
    use hfdrive_protocol::{ConnectionState, Request, ResponseResult};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    fn commit(byte: u8) -> hfdrive_core::ids::CommitId {
        hfdrive_core::ids::CommitId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
            .expect("nonzero commit id")
    }

    fn baseline(observed: Option<u8>, applied: Option<u8>) -> hfdrive_state::PublicationBaseline {
        hfdrive_state::PublicationBaseline {
            observed_commit: observed.map(commit),
            published_commit: None,
            applied_commit: applied.map(commit),
        }
    }

    fn reconciled() -> hfdrive_state::PublicationBaseline {
        baseline(Some(1), Some(1))
    }

    fn quiet() -> hfdrive_state::PublicationBaseline {
        baseline(None, Some(1))
    }

    fn clean() -> WorkCounts {
        WorkCounts {
            pending_files: 0,
            dirty_files: 0,
            conflict_files: 0,
            complete: true,
            current: true,
        }
    }

    #[test]
    fn evidence_warning_without_a_primary_error_is_busy() {
        let mut last_error = None;
        add_evidence_error(&mut last_error, RESIDENCY_EVIDENCE);
        let error = last_error.unwrap();
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        assert_eq!(error.message, RESIDENCY_EVIDENCE);
    }

    #[test]
    fn evidence_warning_preserves_primary_error_code_and_message() {
        let mut last_error = Some(wire::ErrorObject {
            code: wire::ProtocolErrorCode::Timeout,
            message: "the capture round failed".to_owned(),
            retry_after_ms: None,
        });
        add_evidence_error(&mut last_error, VISIBILITY_EVIDENCE);
        let error = last_error.unwrap();
        assert_eq!(error.code, wire::ProtocolErrorCode::Timeout);
        assert_eq!(
            error.message,
            format!("the capture round failed; {VISIBILITY_EVIDENCE}")
        );
    }

    #[tokio::test]
    async fn missing_root_returns_no_residency_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing");
        assert!(residency(&missing).await.unwrap().disk.is_none());
    }

    #[test]
    fn residency_removal_after_enumeration_stays_offline() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("measured.txt"), b"enumerated bytes").unwrap();
        let observed = scan_residency(&root, || {
            // The walk and logging have completed, but publication has not.
            std::fs::remove_dir_all(&root).unwrap();
        })
        .unwrap();
        assert!(
            observed.disk.is_none(),
            "the final direct root observation wins over the completed walk"
        );
    }

    #[test]
    fn residency_directory_replaced_by_file_stays_offline() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("measured.txt"), b"enumerated bytes").unwrap();
        let observed = scan_residency(&root, || {
            std::fs::remove_dir_all(&root).unwrap();
            std::fs::write(&root, b"replacement is not a directory").unwrap();
        })
        .unwrap();
        assert!(
            observed.disk.is_none(),
            "metadata success for a replacement file cannot publish the old directory's residency"
        );
    }

    #[test]
    fn residency_directory_replaced_by_empty_directory_publishes_no_old_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("measured.txt"), b"old directory bytes").unwrap();
        let observed = scan_residency(&root, || {
            let renamed = directory.path().join("renamed-away");
            std::fs::rename(&root, renamed).unwrap();
            std::fs::create_dir(&root).unwrap();
        })
        .unwrap();
        assert!(
            observed.disk.is_none(),
            "the same path with a new volume/file identity is not the scanned root"
        );
    }

    #[test]
    fn root_observation_and_stamp_are_serialized_across_blocking_threads() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let (reached_tx, reached_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let older_root = root.clone();
        let older = std::thread::spawn(move || {
            observe_root_inner(&older_root, || {
                reached_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
        });
        reached_rx.recv().unwrap();
        let observation_was_serialized = ROOT_OBSERVATION_LOCK.try_lock().is_err();
        std::fs::remove_dir_all(&root).unwrap();
        release_tx.send(()).unwrap();
        let (older_available, older_revision) = older.join().unwrap();
        let (newer_available, newer_revision) = observe_root(&root);
        assert!(observation_was_serialized);
        assert!(older_available);
        assert!(!newer_available);
        assert!(
            newer_revision > older_revision,
            "the older directory observation cannot be stamped after the newer removal"
        );
    }

    fn active(
        paused: bool,
        capability: wire::CapabilityState,
        baseline: &hfdrive_state::PublicationBaseline,
    ) -> Projection {
        decide_projection(
            RuntimeState::Active,
            paused,
            capability,
            baseline,
            clean(),
            None,
            None,
        )
    }

    #[test]
    fn absent_cancelled_or_finished_runtime_is_never_up_to_date() {
        for runtime in [
            RuntimeState::Missing,
            RuntimeState::Cancelled,
            RuntimeState::Finished,
        ] {
            let projection = decide_projection(
                runtime,
                false,
                wire::CapabilityState::Writable,
                &reconciled(),
                clean(),
                None,
                None,
            );
            assert_ne!(
                projection.state,
                wire::ConnectionState::UpToDate,
                "{runtime:?} drives nothing and must never report a successful sync"
            );
            assert_eq!(projection.state, wire::ConnectionState::Offline);
            let message = projection.last_error.expect("actionable explanation");
            assert_eq!(message.message, runtime.describe());
        }
    }

    #[test]
    fn cancelled_runtime_reports_the_cancelled_code() {
        let projection = decide_projection(
            RuntimeState::Cancelled,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            None,
        );
        assert_eq!(
            projection.last_error.expect("explanation").code,
            wire::ProtocolErrorCode::Cancelled
        );
    }

    #[test]
    fn active_runtime_keeps_pause_capability_conflict_pending_precedence() {
        let paused = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::WriteSyncPaused,
            &reconciled(),
            WorkCounts {
                pending_files: 3,
                dirty_files: 2,
                conflict_files: 1,
                complete: true,
                current: true,
            },
            None,
            None,
        );
        assert_eq!(paused.state, wire::ConnectionState::WriteSyncPaused);

        let setup = active(
            false,
            wire::CapabilityState::StorageSetupRequired,
            &reconciled(),
        );
        assert_eq!(setup.state, wire::ConnectionState::StorageSetupRequired);

        let conflict = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 2,
                dirty_files: 1,
                conflict_files: 1,
                complete: true,
                current: true,
            },
            None,
            None,
        );
        assert_eq!(conflict.state, wire::ConnectionState::Conflict);

        let pending = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 1,
                dirty_files: 0,
                conflict_files: 0,
                complete: true,
                current: true,
            },
            None,
            None,
        );
        assert_eq!(pending.state, wire::ConnectionState::PendingUpload);

        let dirty = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 1,
                conflict_files: 0,
                complete: true,
                current: true,
            },
            None,
            None,
        );
        assert_eq!(dirty.state, wire::ConnectionState::PendingUpload);

        let clean_run = active(false, wire::CapabilityState::Writable, &reconciled());
        assert_eq!(clean_run.state, wire::ConnectionState::UpToDate);
    }

    #[test]
    fn incomplete_aggregate_evidence_is_not_up_to_date() {
        let projection = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 0,
                complete: false,
                current: false,
            },
            None,
            None,
        );
        assert_eq!(projection.state, wire::ConnectionState::Offline);
        assert_eq!(
            projection.last_error.unwrap().code,
            wire::ProtocolErrorCode::Busy
        );

        let paused = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::WriteSyncPaused,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 0,
                complete: false,
                current: false,
            },
            None,
            None,
        );
        assert_eq!(paused.state, wire::ConnectionState::WriteSyncPaused);
    }

    #[test]
    fn clean_scan_pause_local_edit_resume_is_not_ready_without_new_scan() {
        assert_eq!(
            active(false, wire::CapabilityState::Writable, &reconciled()).state,
            ConnectionState::UpToDate,
            "the original completed scan was clean",
        );
        let stale_zeroes = WorkCounts {
            pending_files: 0,
            dirty_files: 0,
            conflict_files: 0,
            complete: true,
            current: false,
        };
        let paused = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::WriteSyncPaused,
            &reconciled(),
            stale_zeroes,
            None,
            None,
        );
        assert_eq!(paused.state, ConnectionState::WriteSyncPaused);

        // A local edit while paused does not rewrite the retained display
        // zeroes. Resume must not reinterpret them as fresh readiness evidence.
        let resumed = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            stale_zeroes,
            None,
            None,
        );
        assert_eq!(resumed.state, ConnectionState::Offline);
        let error = resumed.last_error.expect("stale work explanation");
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        assert!(
            error.message.contains("may have changed"),
            "{}",
            error.message
        );
    }

    #[test]
    fn unknown_or_unreconciled_baseline_is_never_up_to_date() {
        let unknown = active(
            false,
            wire::CapabilityState::Writable,
            &baseline(None, None),
        );
        assert_eq!(unknown.state, wire::ConnectionState::Offline);
        assert!(unknown.last_error.is_some());

        let applied_only = active(
            false,
            wire::CapabilityState::Writable,
            &baseline(None, Some(1)),
        );
        assert_eq!(
            applied_only.state,
            wire::ConnectionState::UpToDate,
            "an initialized but quiet connection is reconciled at its applied commit"
        );

        let moved = active(
            false,
            wire::CapabilityState::Writable,
            &baseline(Some(2), Some(1)),
        );
        assert_eq!(moved.state, wire::ConnectionState::Offline);
        assert!(
            moved.last_error.is_some(),
            "a newer observed commit waiting to be absorbed is not a completed sync"
        );

        let applied_without_observation = active(false, wire::CapabilityState::Writable, &quiet());
        assert_eq!(
            applied_without_observation.state,
            wire::ConnectionState::UpToDate
        );
    }

    #[test]
    fn persistence_watch_failure_blocks_up_to_date_but_stream_issue_does_not() {
        let persistence = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            Some(WatchFailure::Persistence),
            None,
        );
        assert_ne!(persistence.state, wire::ConnectionState::UpToDate);
        assert_eq!(persistence.state, wire::ConnectionState::Offline);
        let message = persistence.last_error.expect("explanation");
        assert_eq!(message.message, WatchFailure::Persistence.describe());

        // An SSE-only stream issue never erases a proven healthy independent
        // HEAD reconciliation.
        let stream = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            Some(WatchFailure::Stream(
                crate::remote_watch::WatchIssue::Transport,
            )),
            None,
        );
        assert_eq!(stream.state, wire::ConnectionState::UpToDate);
        assert!(stream.last_error.is_none());
    }

    #[test]
    fn recorded_work_error_is_offline_with_its_message() {
        let projection = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            Some(&HealthError::Work(
                "the round failed and was recorded".to_owned(),
            )),
        );
        assert_eq!(projection.state, wire::ConnectionState::Offline);
        let message = projection.last_error.expect("explanation");
        assert_eq!(message.message, "the round failed and was recorded");
        assert_eq!(message.code, wire::ProtocolErrorCode::Timeout);
    }

    /// An unstarted inventory is unknown evidence, never a recorded failure:
    /// before any listing ran there is nothing to report as `Offline`/
    /// `Timeout`. The projection stays inside the legacy wire vocabulary —
    /// `PendingUpload`, spelled `pending_upload`, for old decoders — while the
    /// typed `Busy` inventory-unstarted diagnostic carries the "pending
    /// discovery" meaning, the missing remote evidence still gates
    /// `UpToDate`, and a recorded durable watch failure keeps its own code
    /// ahead of that pending evidence.
    #[test]
    fn unstarted_inventory_projects_the_legacy_pending_state_with_the_busy_diagnostic() {
        let projection = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            Some(&HealthError::InventoryUnstarted),
        );
        assert_ne!(projection.state, wire::ConnectionState::UpToDate);
        assert_eq!(projection.state, wire::ConnectionState::PendingUpload);
        // Old decoders stay valid: the wire spelling is a pre-existing value.
        assert_eq!(
            serde_json::to_value(projection.state).unwrap(),
            serde_json::json!("pending_upload"),
        );
        let error = projection.last_error.expect("unknown evidence is named");
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        assert_eq!(error.message, HealthError::INVENTORY_UNSTARTED);

        // A recorded work failure keeps the failure pairing: only the
        // unstarted inventory is projected as pending evidence.
        let failure = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            Some(&HealthError::Work(
                "the round failed and was recorded".to_owned(),
            )),
        );
        assert_eq!(failure.state, wire::ConnectionState::Offline);
        let error = failure.last_error.expect("the failure is named");
        assert_eq!(error.code, wire::ProtocolErrorCode::Timeout);

        // Pending local work stays the primary, actionable projection with
        // the pending evidence kept visible beside it.
        let pending = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 1,
                dirty_files: 0,
                conflict_files: 0,
                complete: true,
                current: true,
            },
            None,
            Some(&HealthError::InventoryUnstarted),
        );
        assert_eq!(pending.state, wire::ConnectionState::PendingUpload);
        let error = pending
            .last_error
            .expect("the unknown evidence stays visible");
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        assert!(
            error.message.contains(HealthError::INVENTORY_UNSTARTED),
            "{}",
            error.message
        );

        // A recorded durable watch failure never loses its code to the
        // unstarted inventory: it projects first and the pending evidence is
        // appended as secondary evidence.
        let watched = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            Some(WatchFailure::Persistence),
            Some(&HealthError::InventoryUnstarted),
        );
        assert_eq!(watched.state, wire::ConnectionState::WriteSyncPaused);
        let error = watched
            .last_error
            .expect("the watch failure and the pending evidence");
        assert_eq!(error.code, wire::ProtocolErrorCode::Internal);
        assert!(
            error.message.contains(WatchFailure::Persistence.describe()),
            "{}",
            error.message
        );
        assert!(
            error.message.contains(HealthError::INVENTORY_UNSTARTED),
            "{}",
            error.message
        );

        // Cold resume: aggregates are unmeasured but no counter read failed.
        // Unmeasured counters never bury the unstarted inventory behind an
        // `Offline` projection: the pending-discovery projection stands with
        // the counter caveat appended as secondary evidence.
        let cold = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 0,
                complete: false,
                current: false,
            },
            None,
            Some(&HealthError::InventoryUnstarted),
        );
        assert_eq!(cold.state, wire::ConnectionState::PendingUpload);
        let error = cold.last_error.expect("unstarted with the counter caveat");
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        assert!(
            error.message.starts_with(HealthError::INVENTORY_UNSTARTED),
            "{}",
            error.message
        );
        assert!(error.message.contains(COUNTS_EVIDENCE), "{}", error.message);

        // A real durable watch failure still outranks that projection, even
        // with unmeasured counters.
        let cold_watched = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 0,
                complete: false,
                current: false,
            },
            Some(WatchFailure::Persistence),
            Some(&HealthError::InventoryUnstarted),
        );
        assert_eq!(cold_watched.state, wire::ConnectionState::Offline);
        let error = cold_watched.last_error.expect("the watch failure");
        assert_eq!(error.code, wire::ProtocolErrorCode::Internal);

        // An unstarted inventory is never displayed `Offline`, even while the
        // baseline is still unreconciled: the legacy pending state with the
        // inventory-unstarted diagnostic covers both unknowns and readiness
        // stays gated.
        let fresh = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &baseline(None, None),
            clean(),
            None,
            Some(&HealthError::InventoryUnstarted),
        );
        assert_eq!(fresh.state, wire::ConnectionState::PendingUpload);
        assert!(
            fresh
                .last_error
                .is_some_and(|error| error.message == HealthError::INVENTORY_UNSTARTED),
        );
    }

    #[test]
    fn conflict_retains_work_and_persistence_errors() {
        let projection = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 1,
                complete: true,
                current: true,
            },
            Some(WatchFailure::Persistence),
            Some(&HealthError::Work(
                "the publication round failed".to_owned(),
            )),
        );
        assert_eq!(projection.state, ConnectionState::Conflict);
        let error = projection.last_error.expect("both independent diagnostics");
        assert_eq!(error.code, wire::ProtocolErrorCode::Timeout);
        assert!(
            error.message.contains("the publication round failed"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains(WatchFailure::Persistence.describe()),
            "{}",
            error.message
        );

        let pending = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::Writable,
            &reconciled(),
            WorkCounts {
                pending_files: 1,
                dirty_files: 0,
                conflict_files: 0,
                complete: true,
                current: true,
            },
            Some(WatchFailure::Persistence),
            None,
        );
        assert_eq!(pending.state, ConnectionState::PendingUpload);
        assert_eq!(
            pending.last_error.expect("persistence diagnostic").message,
            WatchFailure::Persistence.describe(),
        );
    }

    #[test]
    fn read_only_and_writable_capabilities_project_up_to_date_when_clean() {
        for capability in [
            wire::CapabilityState::ReadOnly,
            wire::CapabilityState::Writable,
        ] {
            let projection = active(false, capability, &reconciled());
            assert_eq!(projection.state, wire::ConnectionState::UpToDate);
        }
    }

    #[test]
    fn baseline_reconciliation_is_exact() {
        assert!(!baseline_reconciled(&baseline(None, None)));
        assert!(baseline_reconciled(&baseline(None, Some(1))));
        assert!(baseline_reconciled(&baseline(Some(1), Some(1))));
        assert!(!baseline_reconciled(&baseline(Some(2), Some(1))));
        assert!(!baseline_reconciled(&baseline(Some(1), None)));
    }

    #[test]
    fn paused_with_recorded_work_error_stays_resumable_and_retains_error() {
        // An errored paused drive must project WriteSyncPaused (so the
        // consumer can resume), must not claim UpToDate, and must retain the
        // recorded error so the issue stays visible.
        let projection = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            Some(&HealthError::Work(
                "the round failed and was recorded".to_owned(),
            )),
        );
        assert_eq!(projection.state, wire::ConnectionState::WriteSyncPaused);
        assert_ne!(projection.state, wire::ConnectionState::UpToDate);
        let message = projection
            .last_error
            .expect("the recorded work error is retained");
        assert_eq!(message.message, "the round failed and was recorded");
        assert_eq!(message.code, wire::ProtocolErrorCode::Timeout);

        // A paused drive without a recorded error still has no last_error.
        let quiet = decide_projection(
            RuntimeState::Active,
            true,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            None,
        );
        assert_eq!(quiet.state, wire::ConnectionState::WriteSyncPaused);
        assert!(quiet.last_error.is_none());

        // Inactive runtime still projects Offline even when paused with an
        // error: nothing is driving the root.
        let inactive = decide_projection(
            RuntimeState::Missing,
            true,
            wire::CapabilityState::Writable,
            &reconciled(),
            clean(),
            None,
            Some(&HealthError::Work(
                "the round failed and was recorded".to_owned(),
            )),
        );
        assert_eq!(inactive.state, wire::ConnectionState::Offline);
    }

    #[test]
    fn cold_control_preserves_persistence_error_and_appends_unknown_counters() {
        let projection = decide_projection(
            RuntimeState::Active,
            false,
            wire::CapabilityState::ReadOnly,
            &reconciled(),
            WorkCounts {
                pending_files: 0,
                dirty_files: 0,
                conflict_files: 0,
                complete: false,
                current: false,
            },
            Some(WatchFailure::Persistence),
            None,
        );
        assert_eq!(projection.state, wire::ConnectionState::Offline);
        let mut last_error = projection.last_error;
        add_evidence_error(&mut last_error, COUNTS_EVIDENCE);
        let error = last_error.expect("persistence and counter evidence");
        assert_eq!(error.code, wire::ProtocolErrorCode::Internal);
        assert_eq!(
            error.message,
            format!(
                "{}; {COUNTS_EVIDENCE}",
                WatchFailure::Persistence.describe()
            )
        );
    }

    type StatusRuntime = crate::sync::controller::ConnectionRuntime<
        crate::sync::remote::LiveRemote<
            crate::tokens::DurableTokens,
            hfdrive_publication::S3Transport,
        >,
    >;

    // -----------------------------------------------------------------------
    // Manual removal instructions in user-visible status
    // -----------------------------------------------------------------------

    fn manual_instruction() -> &'static str {
        "Delete docs/gone.txt in the Hub: HFDrive cannot guard a remote deletion, so its bytes stay until you remove them."
    }

    /// The exact manual removal instructions stay in user-visible status until
    /// settlement: a clean projection never reads `UpToDate` while they
    /// exist, and any other projection carries the exact text.
    #[test]
    fn manual_removal_instructions_stay_visible_until_settlement() {
        let clean = with_manual_instructions(
            Projection::state(ConnectionState::UpToDate),
            &[manual_instruction().to_owned()],
        );
        assert_eq!(clean.state, ConnectionState::Offline);
        assert_eq!(
            clean.last_error.as_ref().unwrap().message,
            manual_instruction()
        );

        let busy = with_manual_instructions(
            Projection::offline(wire::ProtocolErrorCode::Busy, "work counters are stale"),
            &[manual_instruction().to_owned()],
        );
        assert_eq!(busy.state, ConnectionState::Offline);
        let message = &busy.last_error.as_ref().unwrap().message;
        assert!(message.contains("work counters are stale"), "{message}");
        assert!(message.contains(manual_instruction()), "{message}");

        // Settlement: the instruction is gone and the projection is untouched.
        let settled = with_manual_instructions(Projection::state(ConnectionState::UpToDate), &[]);
        assert_eq!(settled.state, ConnectionState::UpToDate);
        assert!(settled.last_error.is_none());
    }

    struct AgreementSpec<'a> {
        path: &'a str,
        kind: hfdrive_core::path_agreement::TransitionKind,
        desired: hfdrive_core::path_agreement::DesiredState,
        pending: Option<Option<String>>,
    }

    fn agreement_row(
        connection: ConnectionId,
        workspace: hfdrive_core::ids::WorkspaceId,
        root_item: hfdrive_core::ids::ItemId,
        revision: u64,
        spec: AgreementSpec<'_>,
    ) -> hfdrive_state::PathAgreementRow {
        let AgreementSpec {
            path,
            kind,
            desired,
            pending,
        } = spec;
        use hfdrive_core::path_agreement::{
            AgreedDeletion, AgreedState, AgreementBinding, PathAgreement, PendingTransition,
            TransitionEvidence,
        };
        let path = hfdrive_core::storage::OrdinaryPath::new(path.to_owned()).unwrap();
        let record = PathAgreement {
            schema_version: hfdrive_core::format::SCHEMA_VERSION,
            revision,
            binding: AgreementBinding {
                owner_id: hfdrive_core::storage::OwnerId::new("test-owner".to_owned()).unwrap(),
                bucket_id: hfdrive_core::storage::BucketId::new("test-bucket".to_owned()).unwrap(),
                workspace_id: workspace,
                root_id: root_item,
            },
            path: path.clone(),
            agreed: AgreedState::Deleted(AgreedDeletion {
                item_id: hfdrive_core::ids::ItemId::new(),
                revision: hfdrive_core::ids::OperationId::new(),
            }),
            pending: pending.map(|manual_action| PendingTransition {
                operation_id: hfdrive_core::ids::OperationId::new(),
                kind,
                desired: desired.clone(),
                evidence: TransitionEvidence {
                    candidate: None,
                    destination: None,
                },
                intent: None,
                manual_action,
            }),
        };
        let record_json =
            String::from_utf8(hfdrive_core::path_agreement::to_bytes(&record).unwrap()).unwrap();
        hfdrive_state::PathAgreementRow {
            connection_id: connection,
            path_hash: hfdrive_core::path_agreement::path_hash(&path),
            path,
            record_json,
            revision,
            remote_etag: Some("\"entry\"".to_owned()),
            staging_json: None,
        }
    }

    fn manual_row(
        connection: ConnectionId,
        workspace: hfdrive_core::ids::WorkspaceId,
        root_item: hfdrive_core::ids::ItemId,
        revision: u64,
        manual_action: Option<String>,
    ) -> hfdrive_state::PathAgreementRow {
        agreement_row(
            connection,
            workspace,
            root_item,
            revision,
            AgreementSpec {
                path: "docs/gone.txt",
                kind: TransitionKind::Delete,
                desired: DesiredState::Deleted,
                pending: manual_action.map(Some),
            },
        )
    }

    fn automatic_pending_row(
        connection: ConnectionId,
        workspace: hfdrive_core::ids::WorkspaceId,
        root_item: hfdrive_core::ids::ItemId,
        index: usize,
    ) -> hfdrive_state::PathAgreementRow {
        agreement_row(
            connection,
            workspace,
            root_item,
            1,
            AgreementSpec {
                path: &format!("docs/automatic-{index}.txt"),
                kind: TransitionKind::Publish,
                desired: DesiredState::Content {
                    size: 0,
                    sha256: hfdrive_core::storage::Sha256Digest::of(b""),
                },
                pending: Some(None),
            },
        )
    }

    /// A valid long Unicode path renders in full in its manual instruction:
    /// the instruction is built from the record's structured paths, never
    /// from bounded stored prose, so nothing overflows or truncates a name.
    #[tokio::test]
    async fn manual_instructions_render_long_unicode_paths_in_full() {
        use hfdrive_core::path_agreement::{DesiredState, TransitionKind};
        let fixture = crate::sync::test_support::connection_fixture().await;
        let long = format!("{}-итог.txt", "фото-отпуск".repeat(12));
        let renamed = format!("{}-новое.txt", "фото-отпуск".repeat(12));
        let delete = agreement_row(
            fixture.connection,
            fixture.workspace,
            fixture.root_item,
            1,
            AgreementSpec {
                path: &long,
                kind: TransitionKind::Delete,
                desired: DesiredState::Deleted,
                pending: Some(Some(
                    crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned(),
                )),
            },
        );
        fixture.account.insert_path_agreement(delete).await.unwrap();
        let rename = agreement_row(
            fixture.connection,
            fixture.workspace,
            fixture.root_item,
            1,
            AgreementSpec {
                path: &renamed,
                kind: TransitionKind::RenameCleanup,
                desired: DesiredState::RenameCleanup {
                    destination: hfdrive_core::storage::OrdinaryPath::new(long.clone()).unwrap(),
                },
                pending: Some(Some(
                    crate::sync::ordinary_work::MANUAL_REMOVE_OLD_NAME.to_owned(),
                )),
            },
        );
        fixture.account.insert_path_agreement(rename).await.unwrap();

        let seen = manual_removal_instructions(&fixture.account, fixture.connection)
            .await
            .unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter().any(
                |instruction| instruction.contains(&long) && instruction.starts_with("Delete ")
            ),
            "the full long path renders in the deletion instruction: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|instruction| instruction.contains(&long) && instruction.contains(&renamed)),
            "both full long paths render in the rename instruction: {seen:?}"
        );
        drop(fixture.account);
        fixture.state.close().await.unwrap();
        fixture.directory.close().unwrap();
    }

    #[tokio::test]
    async fn twenty_five_automatic_transitions_do_not_hide_manual_deletion() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        for index in 0..MANUAL_INSTRUCTION_LIMIT as usize {
            fixture
                .account
                .insert_path_agreement(automatic_pending_row(
                    fixture.connection,
                    fixture.workspace,
                    fixture.root_item,
                    index,
                ))
                .await
                .unwrap();
        }
        // Insert the sole manual action after all 25 automatic transitions.
        // The old query bound discarded it before the manual-action filter.
        let manual = manual_row(
            fixture.connection,
            fixture.workspace,
            fixture.root_item,
            1,
            Some(crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned()),
        );
        let manual_hash = manual.path_hash.as_bytes().to_vec();
        fixture.account.insert_path_agreement(manual).await.unwrap();
        // Make the manual row unambiguously 26th in the durable query's
        // (created_at_ms, path_hash) order, independent of clock granularity.
        let paths = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"));
        let raw =
            rusqlite::Connection::open(paths.account(fixture.account.account_key()).database())
                .unwrap();
        assert_eq!(raw.execute(
            "UPDATE path_agreements SET created_at_ms = ?3 WHERE connection_id = ?1 AND path_hash = ?2",
            rusqlite::params![fixture.connection.as_bytes().as_slice(), manual_hash, i64::MAX],
        ).unwrap(), 1);
        drop(raw);

        assert_eq!(
            manual_removal_instructions(&fixture.account, fixture.connection)
                .await
                .unwrap(),
            vec![manual_instruction().to_owned()],
        );
        drop(fixture.account);
        fixture.state.close().await.unwrap();
        fixture.directory.close().unwrap();
    }

    /// The instructions are read from the durable pending transitions, so
    /// they survive a restart and disappear exactly when the transition
    /// settles.
    #[tokio::test]
    async fn manual_removal_instructions_survive_restart_until_settlement() {
        let fixture = crate::sync::test_support::connection_fixture().await;
        fixture
            .account
            .insert_path_agreement(manual_row(
                fixture.connection,
                fixture.workspace,
                fixture.root_item,
                1,
                Some(crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned()),
            ))
            .await
            .unwrap();
        let seen = manual_removal_instructions(&fixture.account, fixture.connection)
            .await
            .unwrap();
        assert_eq!(seen, vec![manual_instruction().to_owned()]);

        // Restart: the durable rows are re-read, the instruction is intact.
        let key = fixture.account.account_key();
        drop(fixture.account);
        fixture.state.close().await.unwrap();
        let state = hfdrive_state::StateStore::open(hfdrive_state::StatePaths::new(
            fixture.directory.path().join("state"),
        ))
        .await
        .unwrap();
        let account = state.open_account(key).await.unwrap();
        let seen = manual_removal_instructions(&account, fixture.connection)
            .await
            .unwrap();
        assert_eq!(seen, vec![manual_instruction().to_owned()]);

        // Settlement: the transition is no longer pending and the exact
        // instruction leaves the status with it.
        account
            .update_path_agreement(
                manual_row(
                    fixture.connection,
                    fixture.workspace,
                    fixture.root_item,
                    2,
                    None,
                ),
                1,
            )
            .await
            .unwrap();
        assert!(
            manual_removal_instructions(&account, fixture.connection)
                .await
                .unwrap()
                .is_empty()
        );
        state.close().await.unwrap();
        fixture.directory.close().unwrap();
    }

    /// The full projection carries the exact manual removal instruction until
    /// settlement — through the same durable evidence on every call.
    #[tokio::test]
    async fn status_projects_manual_removal_instructions_until_settlement() {
        let fixture = StatusFixture::open().await;
        fixture
            .account
            .insert_path_agreement(manual_row(
                fixture.connection,
                fixture.workspace,
                fixture.root_item,
                1,
                Some(crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned()),
            ))
            .await
            .unwrap();
        let status = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_ne!(status.state, ConnectionState::UpToDate);
        let message = status
            .last_error
            .expect("the instruction is user-visible")
            .message;
        assert!(message.contains(manual_instruction()), "{message}");

        // Settlement: the instruction disappears with the pending transition.
        fixture
            .account
            .update_path_agreement(
                manual_row(
                    fixture.connection,
                    fixture.workspace,
                    fixture.root_item,
                    2,
                    None,
                ),
                1,
            )
            .await
            .unwrap();
        let status = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let message = status
            .last_error
            .map(|error| error.message)
            .unwrap_or_default();
        assert!(!message.contains(manual_instruction()), "{message}");
        fixture.close().await;
    }

    struct StatusFixture {
        directory: tempfile::TempDir,
        provider: Arc<Provider>,
        account: hfdrive_state::AccountStore,
        connection: ConnectionId,
        root: std::path::PathBuf,
        workspace: hfdrive_core::ids::WorkspaceId,
        root_item: hfdrive_core::ids::ItemId,
        runtime: Option<Arc<StatusRuntime>>,
    }

    impl StatusFixture {
        async fn open() -> Self {
            let fixture = crate::sync::test_support::connection_fixture().await;
            let paths = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"));
            let key = fixture.account.account_key();
            let envelope = hfdrive_auth::CredentialEnvelope {
                schema: hfdrive_auth::store::ENVELOPE_SCHEMA,
                issuer: "https://huggingface.co".to_owned(),
                subject: "sync-fixture".to_owned(),
                namespace: "fixture-person".to_owned(),
                avatar_url: None,
                orgs: Vec::new(),
                granted_scopes: Some(vec!["openid".to_owned(), "profile".to_owned()]),
                covered_purpose: hfdrive_auth::LoginPurpose::WriteStorage,
                login_flow: hfdrive_auth::LoginFlow::Pkce,
                generation: 1,
                authorization_epoch: 1,
                lifetime_secs: 3_600,
                expires_at: 4_000_000_000,
                access_token: "status-fixture-not-a-live-token".to_owned(),
                refresh_token: None,
            };
            hfdrive_auth::AccountCredentialStore::open(paths.account(key).credentials(), key)
                .unwrap()
                .save(&envelope)
                .unwrap();
            fixture.state.select_account(key).await.unwrap();
            fixture.state.close().await.unwrap();
            // Read-only capability needs no storage probe fixture. It still
            // exercises the same pause/resume projection precedence.
            for database in [paths.account(key).database(), paths.control_database()] {
                let raw = rusqlite::Connection::open(database).unwrap();
                raw.execute(
                    "UPDATE connections SET config_json = json_set(config_json, '$.visibility', 'private'), mode = 'read_only' WHERE connection_id = ?1",
                    rusqlite::params![fixture.connection.as_bytes().as_slice()],
                ).unwrap();
            }

            let mut provider = Provider::open(paths.clone(), "S-1-5-21-status-fixture".to_owned())
                .await
                .unwrap();
            let auth = hfdrive_auth::AuthManager::new(
                hfdrive_auth::AuthConfig::production(),
                paths.base().to_path_buf(),
                None,
            );
            auth.restore_account(key).unwrap();
            let mutable = Arc::get_mut(&mut provider).unwrap();
            mutable.tokens = Arc::new(crate::tokens::DurableTokens::new(auth.clone()));
            mutable.auth = auth;
            *mutable.engine_account.lock().await = Some(key);
            let account = provider.state.open_account(key).await.unwrap();
            Self {
                directory: fixture.directory,
                provider,
                account,
                connection: fixture.connection,
                root: fixture.root,
                workspace: fixture.workspace,
                root_item: fixture.root_item,
                runtime: None,
            }
        }

        async fn add_connection(
            &self,
            account_key: AccountKey,
            label: &str,
            root: std::path::PathBuf,
        ) -> hfdrive_state::ConnectionRecord {
            let template = self
                .provider
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .into_iter()
                .find(|record| record.connection_id == self.connection)
                .unwrap();
            let mut binding = template.binding;
            binding.account_key = account_key;
            binding.workspace_id = hfdrive_core::ids::WorkspaceId::new();
            binding.bucket.bucket_id =
                hfdrive_core::storage::BucketId::new(label.to_owned()).unwrap();
            binding.bucket.bucket_name =
                hfdrive_core::storage::BucketName::new(label.to_owned()).unwrap();
            std::fs::create_dir_all(&root).unwrap();
            let setup = self
                .provider
                .state
                .reserve_setup(hfdrive_state::SetupDraft {
                    operation_id: hfdrive_core::ids::OperationId::new(),
                    account_key,
                    binding,
                    initialize: false,
                })
                .await
                .unwrap();
            self.provider
                .state
                .attach_setup_preview(
                    setup.setup_id,
                    serde_json::json!({
                        "root_item_id": hfdrive_core::ids::ItemId::new().to_string(),
                        "visibility": "private",
                    }),
                    root,
                    hfdrive_state::ConnectionMode::ReadOnly,
                )
                .await
                .unwrap();
            self.provider
                .state
                .finalize_setup(setup.setup_id)
                .await
                .unwrap();
            self.provider
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .into_iter()
                .find(|record| record.connection_id == setup.connection_id)
                .unwrap()
        }

        async fn attach_runtime(&mut self) {
            let record = self
                .provider
                .state
                .reconcile_connections()
                .await
                .unwrap()
                .into_iter()
                .find(|record| record.connection_id == self.connection)
                .unwrap();
            let remote = self
                .provider
                .remote_for(&record, &self.provider.current_account().unwrap())
                .unwrap();
            let cancel = self.provider.shutdown.child_token();
            let (_notifications, receiver) = tokio::sync::mpsc::channel(1);
            let runtime = crate::sync::controller::ConnectionRuntime::start(
                crate::sync::controller::ConnectionConfig {
                    connection_id: self.connection,
                    workspace: self.workspace,
                    root_item_id: self.root_item,
                    device_id: self.provider.device_id,
                    root: self.root.clone(),
                    staging_dir: self.directory.path().join("status-snapshots"),
                    recovery_dir: self.directory.path().join("status-recovery"),
                    mode: record.mode,
                    start_paused: true,
                },
                self.account.clone(),
                remote,
                Arc::new(self.provider.scheduler.clone()),
                Arc::new(crate::sync::activity::ActivityRegistry::new()),
                cancel.clone(),
                receiver,
            );
            runtime.attach_pump_for_test().await;
            runtime.resume();
            runtime.freeze_health_for_test();
            self.provider
                .engine
                .as_ref()
                .unwrap()
                .insert_runtime_for_test(runtime.clone(), cancel)
                .await;
            self.runtime = Some(runtime);
        }

        fn status(&self) -> wire::ConnectionStatus {
            self.provider
                .status
                .borrow()
                .connections
                .iter()
                .find(|status| status.connection_id == *self.connection.as_uuid())
                .unwrap()
                .clone()
        }

        async fn request(&self, paused: bool) -> ResponseResult {
            let request = if paused {
                Request::Pause(wire::PauseRequest {
                    operation_id: Uuid::new_v4(),
                    connection_id: Some(*self.connection.as_uuid()),
                })
            } else {
                Request::Resume(wire::ResumeRequest {
                    operation_id: Uuid::new_v4(),
                    connection_id: Some(*self.connection.as_uuid()),
                })
            };
            self.provider
                .dispatch(request, CancellationToken::new())
                .await
                .result
                .unwrap()
        }

        async fn close(self) {
            self.provider.drain().await.unwrap();
            self.provider.close_aggregate_readers_for_test().await;
            let Self {
                directory,
                provider,
                account,
                runtime,
                ..
            } = self;
            drop(runtime);
            drop(account);
            let provider = Arc::try_unwrap(provider)
                .unwrap_or_else(|_| panic!("status fixture still has a provider owner"));
            let Provider { state, engine, .. } = provider;
            drop(engine);
            let state = Arc::try_unwrap(state)
                .unwrap_or_else(|_| panic!("status fixture still has a state owner"));
            state.close().await.unwrap();
            directory.close().unwrap();
        }
    }

    fn test_decision(capability: wire::CapabilityState) -> ProjectionDecision {
        ProjectionDecision {
            runtime: RuntimeState::Active,
            paused: false,
            capability,
            baseline: reconciled(),
            watch: None,
            work_error: None,
            manual: Vec::new(),
            manual_observation_revision: 0,
        }
    }

    fn projected_for_test(
        status: &wire::ConnectionStatus,
        revision: u64,
        root_available: bool,
    ) -> ProjectedConnection {
        let decision = test_decision(status.capability);
        let projection = if root_available {
            decision.project(WorkCounts {
                pending_files: status.pending_files,
                dirty_files: status.dirty_files,
                conflict_files: status.conflict_files,
                complete: true,
                current: true,
            })
        } else {
            Projection::offline(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "the older scan observed the root missing",
            )
        };
        let mut projected = ProjectedConnection {
            status: status.clone(),
            evidence: CachedConnection {
                measurement_revision: revision,
                ..CachedConnection::default()
            },
            decision,
            projection,
            root_available,
            root_observation_revision: revision,
            baseline_observation_revision: revision,
            counts_current: true,
            aggregates_complete: true,
            residency_known: true,
        };
        projected.evidence.root_observation_revision = projected.root_observation_revision;
        projected.evidence.root_available = Some(projected.root_available);
        projected.evidence.baseline_observation_revision = projected.baseline_observation_revision;
        projected.evidence.observed_generation = projected.status.observed_generation;
        projected.evidence.decision = Some(projected.decision.clone());
        projected.evidence.capability = Some(projected.status.capability);
        projected.evidence.unavailable_projection = Some(projected.projection.clone());
        projected.evidence.counts_current = true;
        projected.evidence.visibility = Some(status.bucket.visibility);
        projected.evidence.visibility_observation_revision = revision;
        projected
    }

    async fn next_status_snapshot(
        receiver: &mut watch::Receiver<crate::StatusSnapshot>,
    ) -> crate::StatusSnapshot {
        tokio::time::timeout(std::time::Duration::from_secs(2), receiver.changed())
            .await
            .expect("status event is bounded")
            .unwrap();
        receiver.borrow_and_update().clone()
    }

    #[tokio::test]
    async fn full_scan_preserves_newer_single_measurement_and_new_connection() {
        let fixture = StatusFixture::open().await;
        let original = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let mut newer_a = original.clone();
        newer_a.local_bytes = original.local_bytes.saturating_add(123);
        newer_a.updated_at = "newer-single-connection-measurement".to_owned();
        let new_connection = ConnectionId::from_uuid(Uuid::new_v4()).unwrap();
        let mut new_row = original.clone();
        new_row.connection_id = *new_connection.as_uuid();
        new_row.root_path = "newly-connected-drive".to_owned();

        let mut publication = StatusPublication::default();
        publication.evidence.insert(
            fixture.connection,
            CachedConnection {
                measurement_revision: 12,
                ..CachedConnection::default()
            },
        );
        publication.evidence.insert(
            new_connection,
            CachedConnection {
                measurement_revision: 12,
                ..CachedConnection::default()
            },
        );
        let stale_a = projected_for_test(&original, 11, true);
        let mut retired = RetiredReaders::empty();
        let merged = merge_scanned_connections(
            &mut publication,
            11,
            &[newer_a.clone(), new_row.clone()],
            vec![(fixture.connection, stale_a)],
            true,
            &mut retired,
        );

        assert_eq!(merged.len(), 2);
        assert!(merged.iter().any(|status| status == &newer_a));
        assert!(merged.iter().any(|status| status == &new_row));
        assert_eq!(
            publication
                .evidence
                .get(&fixture.connection)
                .unwrap()
                .measurement_revision,
            12,
            "the older full scan did not replace A's newer evidence",
        );
        drop(publication);
        fixture.close().await;
    }

    #[tokio::test]
    async fn authoritative_unlink_fences_an_older_single_connection_scan() {
        let fixture = StatusFixture::open().await;
        let original = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let mut publication = StatusPublication::default();

        let mut retired = RetiredReaders::empty();
        let removed = merge_scanned_connections(
            &mut publication,
            20,
            std::slice::from_ref(&original),
            Vec::new(),
            true,
            &mut retired,
        );
        assert!(
            removed.is_empty(),
            "the newer full inventory removed the row"
        );
        assert_eq!(
            publication
                .evidence
                .get(&fixture.connection)
                .unwrap()
                .measurement_revision,
            20,
            "the removal leaves an ordering fence",
        );

        let stale = projected_for_test(&original, 19, true);
        let reinserted = merge_scanned_connections(
            &mut publication,
            19,
            &[],
            vec![(fixture.connection, stale)],
            false,
            &mut retired,
        );
        assert!(
            reinserted.is_empty(),
            "the older single scan cannot resurrect the unlinked row"
        );
        drop(publication);
        fixture.close().await;
    }

    #[tokio::test]
    async fn authoritative_unlink_fences_a_scan_without_a_published_row() {
        let fixture = StatusFixture::open().await;
        let original = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let mut publication = StatusPublication::default();
        publication.evidence.insert(
            fixture.connection,
            CachedConnection {
                inflight_revision: 19,
                ..CachedConnection::default()
            },
        );
        let mut retired = RetiredReaders::empty();
        let removed =
            merge_scanned_connections(&mut publication, 20, &[], Vec::new(), true, &mut retired);
        assert!(removed.is_empty());
        assert_eq!(
            publication
                .evidence
                .get(&fixture.connection)
                .unwrap()
                .inventory_revision,
            20
        );

        let stale = projected_for_test(&original, 19, true);
        let reinserted = merge_scanned_connections(
            &mut publication,
            19,
            &[],
            vec![(fixture.connection, stale)],
            false,
            &mut retired,
        );
        assert!(
            reinserted.is_empty(),
            "removal wins even without a display row"
        );
        drop(publication);
        retired.close().await;
        fixture.close().await;
    }

    #[tokio::test]
    async fn unlinking_a_scan_without_a_row_returns_not_found() {
        let fixture = StatusFixture::open().await;
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("single scan starts before any row is published")
            .unwrap();
        fixture
            .account
            .remove_connection(fixture.connection)
            .await
            .unwrap();
        assert!(
            fixture
                .provider
                .connection_statuses()
                .await
                .unwrap()
                .is_empty()
        );
        release_tx.send(()).unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("fenced single scan finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::NotFound);
        assert!(fixture.provider.status.borrow().connections.is_empty());
        fixture.close().await;
    }

    #[tokio::test]
    async fn newer_single_not_found_removes_row_retained_for_inflight_read() {
        let fixture = StatusFixture::open().await;
        let original = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        fixture
            .account
            .remove_connection(fixture.connection)
            .await
            .unwrap();
        let single_revision = fixture.provider.status_revision.load(Ordering::Acquire) + 2;
        fixture
            .provider
            .lock_status_publication()
            .evidence
            .get_mut(&fixture.connection)
            .unwrap()
            .inflight_revision = single_revision;

        // The full inventory has no row, but the newer in-flight registration
        // temporarily keeps the displayed row until that read reaches an outcome.
        let full = fixture.provider.connection_statuses().await.unwrap();
        assert_eq!(full, vec![original.clone()]);
        let error = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::NotFound);
        assert!(fixture.provider.status.borrow().connections.is_empty());
        let absence_revision = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&fixture.connection)
            .unwrap()
            .inventory_revision;
        assert_eq!(absence_revision, single_revision);

        let mut retired = RetiredReaders::empty();
        let restored_revision = fixture
            .provider
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let restored = {
            let mut publication = fixture.provider.lock_status_publication();
            merge_scanned_connections(
                &mut publication,
                restored_revision,
                &[],
                vec![(
                    fixture.connection,
                    projected_for_test(&original, restored_revision, true),
                )],
                false,
                &mut retired,
            )
        };
        assert_eq!(
            restored.len(),
            1,
            "only a newer successful observation restores"
        );
        retired.close().await;
        fixture.close().await;
    }

    #[tokio::test]
    async fn newer_available_root_wins_over_missing_root_scan_during_merge() {
        let fixture = StatusFixture::open().await;
        let mut missing = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        missing.state = ConnectionState::Offline;
        missing.last_error = Some(wire::ErrorObject {
            code: wire::ProtocolErrorCode::LocalRootInvalid,
            message: "the older scan observed A missing".to_owned(),
            retry_after_ms: None,
        });
        let scanned = projected_for_test(&missing, 20, false);
        let decision = test_decision(missing.capability);
        let control = PublishedControl {
            revision: 22,
            root_observation_revision: 21,
            baseline_observation_revision: 21,
            observed_generation: missing.observed_generation,
            counts_current: false,
            capability: missing.capability,
            root_available: true,
            unavailable_projection: Projection::offline(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "not used because A returned before resume",
            ),
            decision,
        };

        let merged = scanned.merge_control(control);
        assert_ne!(merged.state, ConnectionState::WriteSyncPaused);
        assert!(
            merged
                .last_error
                .as_ref()
                .is_none_or(|error| { error.code != wire::ProtocolErrorCode::LocalRootInvalid }),
            "the resumed root observation must not regain the older LocalRootInvalid"
        );
        assert!(
            merged
                .last_error
                .as_ref()
                .is_some_and(|error| { error.message.contains("may have changed") }),
            "the pre-resume counters remain noncurrent"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn later_missing_root_scan_survives_newer_control_watch_publication() {
        let fixture = StatusFixture::open().await;
        let missing = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        // The control read its root at revision 19, then this scan observed
        // the root missing at revision 20. The control's watch publication at
        // revision 22 is newer, but its filesystem evidence is not.
        let scanned = projected_for_test(&missing, 20, false);
        let control = PublishedControl {
            revision: 22,
            root_observation_revision: 19,
            baseline_observation_revision: 19,
            observed_generation: missing.observed_generation,
            counts_current: false,
            decision: test_decision(missing.capability),
            capability: missing.capability,
            root_available: true,
            unavailable_projection: Projection::offline(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "not used because the control observed an available root",
            ),
        };

        let merged = scanned.merge_control(control);
        assert_eq!(merged.state, ConnectionState::Offline);
        assert_eq!(
            merged
                .last_error
                .expect("the newest root result remains visible")
                .code,
            wire::ProtocolErrorCode::LocalRootInvalid,
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn newer_baseline_read_wins_over_later_control_publication() {
        let fixture = StatusFixture::open().await;
        let status = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let newer = commit(42);
        let mut scanned = projected_for_test(&status, 20, true);
        scanned.baseline_observation_revision = 30;
        scanned.decision.baseline = baseline(Some(42), Some(42));
        scanned.status.observed_generation = Some(9);
        let control = PublishedControl {
            revision: 22,
            root_observation_revision: 21,
            baseline_observation_revision: 21,
            observed_generation: Some(8),
            counts_current: false,
            decision: test_decision(status.capability),
            capability: status.capability,
            root_available: true,
            unavailable_projection: Projection::offline(
                wire::ProtocolErrorCode::LocalRootInvalid,
                "not used",
            ),
        };

        let merged = scanned.merge_control(control);
        assert_eq!(merged.observed_commit, Some(*newer.as_uuid()));
        assert_eq!(merged.applied_commit, Some(*newer.as_uuid()));
        assert_eq!(merged.observed_generation, Some(9));
        fixture.close().await;
    }

    #[tokio::test]
    async fn older_full_scan_uses_its_later_missing_root_observation() {
        let fixture = StatusFixture::open().await;
        let available = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let single = projected_for_test(&available, 20, true);
        let mut publication = StatusPublication::default();
        let mut retired = RetiredReaders::empty();
        let current = merge_scanned_connections(
            &mut publication,
            20,
            std::slice::from_ref(&available),
            vec![(fixture.connection, single)],
            false,
            &mut retired,
        );
        assert_eq!(current.len(), 1);

        // The full request started earlier, but its root read completed after
        // the newer single request observed availability. Root evidence, not
        // the request barrier, determines the displayed availability.
        let mut missing = available.clone();
        missing.state = ConnectionState::Offline;
        missing.last_error = Some(wire::ErrorObject {
            code: wire::ProtocolErrorCode::LocalRootInvalid,
            message: "the full scan observed the root missing".to_owned(),
            retry_after_ms: None,
        });
        let mut full = projected_for_test(&missing, 10, false);
        full.root_observation_revision = 30;
        let merged = merge_scanned_connections(
            &mut publication,
            10,
            &current,
            vec![(fixture.connection, full)],
            true,
            &mut retired,
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].state, ConnectionState::Offline);
        assert_eq!(
            merged[0].last_error.as_ref().unwrap().code,
            wire::ProtocolErrorCode::LocalRootInvalid
        );
        assert_eq!(merged[0].local_bytes, available.local_bytes);
        drop(publication);
        retired.close().await;
        fixture.close().await;
    }

    #[tokio::test]
    async fn overlapping_missing_scan_preserves_latest_completed_residency_revision() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        fixture.provider.set_residency_for_test(
            fixture.connection,
            0,
            0,
            7,
            "initial-completed-measurement",
        );
        let expected_bytes = b"newest successful residency bytes".len() as u64;
        std::fs::write(
            fixture.root.join("newest-successful.txt"),
            b"newest successful residency bytes",
        )
        .unwrap();

        // The older request completes its successful filesystem read first but
        // is held before merging. A newer request then observes the root missing.
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.admission_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let successful = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("successful residency read reaches its merge gate")
            .unwrap();
        std::fs::remove_dir_all(&fixture.root).unwrap();
        let missing = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(missing.state, ConnectionState::Offline);
        assert_eq!(missing.local_bytes, 7);
        assert_eq!(missing.updated_at, "initial-completed-measurement");

        release_tx.send(()).unwrap();
        let merged = tokio::time::timeout(std::time::Duration::from_secs(2), successful)
            .await
            .expect("older successful measurement merges after missing observation")
            .unwrap()
            .unwrap();
        assert_eq!(merged.state, ConnectionState::Offline);
        assert_eq!(merged.local_bytes, expected_bytes);
        assert_ne!(merged.updated_at, "initial-completed-measurement");
        assert!(!merged.updated_at.is_empty());
        assert_eq!(fixture.status().local_bytes, expected_bytes);
        fixture.close().await;
    }

    #[tokio::test]
    async fn older_scan_cannot_overwrite_pause_from_newer_missing_root_scan() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();

        // The older scan has already read unpaused health and durable pause
        // intent when it holds before its residency read.
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let older = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("older scan holds before its residency read")
            .unwrap();
        let (_, mut receiver) = fixture.provider.subscribe();

        // Pause the runtime and commit the durable pause intent without a
        // control publication, then let a newer scan observe the root missing.
        fixture
            .account
            .set_settings(
                format!("connection/{}/paused", fixture.connection),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        fixture.runtime.as_ref().unwrap().pause();
        std::fs::remove_dir_all(&fixture.root).unwrap();
        let missing = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(missing.state, ConnectionState::Offline);
        assert!(
            fixture
                .provider
                .lock_status_publication()
                .evidence
                .get(&fixture.connection)
                .is_some_and(|cached| {
                    cached
                        .decision
                        .as_ref()
                        .is_some_and(|decision| decision.paused)
                }),
            "the newer missing-root scan carries the pause decision",
        );

        // Recreating the root lets the older scan complete a real residency
        // measurement, but its unpaused decision is now the older one.
        std::fs::create_dir_all(&fixture.root).unwrap();
        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), older)
            .await
            .expect("released older scan finishes")
            .unwrap()
            .unwrap();
        assert_eq!(reply.state, ConnectionState::WriteSyncPaused);
        assert_eq!(
            receiver.borrow_and_update().connections[0].state,
            ConnectionState::WriteSyncPaused,
            "the subscribed snapshot keeps the newer pause",
        );
        assert_eq!(fixture.status().state, ConnectionState::WriteSyncPaused);
        fixture.close().await;
    }

    #[tokio::test]
    async fn overlapping_scan_and_resume_recompute_state_and_clear_counter_errors() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let file = hfdrive_core::ids::ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: file,
                parent_id: Some(fixture.root_item),
                name: "conflict.txt".to_owned(),
                name_key: "conflict.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: hfdrive_core::ids::OperationId::new(),
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        fixture
            .account
            .record_conflict(hfdrive_state::ConflictRecord {
                connection_id: fixture.connection,
                conflict_id: hfdrive_core::ids::ConflictId::new(),
                item_id: file,
                competing_ops: vec![
                    hfdrive_core::ids::OperationId::new(),
                    hfdrive_core::ids::OperationId::new(),
                ],
                revisions_json: serde_json::json!({}),
                original_names: vec!["conflict.txt".to_owned()],
                resolution_state: hfdrive_state::ConflictResolution::Unresolved,
                detected_at_ms: None,
            })
            .await
            .unwrap();

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .dispatch(
                    Request::GetStatus(wire::GetStatusRequest {}),
                    CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("fresh scan reaches its residency gate")
            .unwrap();
        let (_, mut receiver) = fixture.provider.subscribe();

        let resume =
            tokio::time::timeout(std::time::Duration::from_secs(2), fixture.request(false))
                .await
                .expect("resume request is bounded behind the held scan");
        let ResponseResult::Resume(_) = resume else {
            panic!("resume reply");
        };
        let cold = next_status_snapshot(&mut receiver).await;
        assert_eq!(cold.connections[0].conflict_files, 0);
        let cold_error = cold.connections[0]
            .last_error
            .clone()
            .expect("cold control exposes incomplete counter evidence");
        let independent_message = cold_error
            .message
            .strip_suffix(format!("; {COUNTS_EVIDENCE}; {RESIDENCY_EVIDENCE}").as_str())
            .expect("cold control retains its independent runtime diagnostic")
            .to_owned();
        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("merged scan finishes")
            .unwrap();
        let ResponseResult::GetStatus(reply) = reply.result.unwrap() else {
            panic!("status reply");
        };
        assert_eq!(reply.connections[0].conflict_files, 1);
        assert_eq!(reply.connections[0].state, ConnectionState::Conflict);
        let error = reply.connections[0]
            .last_error
            .as_ref()
            .expect("fresh counters preserve the independent runtime diagnostic");
        assert_eq!(error.code, cold_error.code);
        assert_eq!(error.message, independent_message);
        assert!(
            !error.message.contains(COUNTS_EVIDENCE),
            "fresh complete counters clear the cold control's counter error"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn merge_preserves_baseline_and_generation_advanced_before_control() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("the older scan passes its baseline and generation reads")
            .unwrap();

        // Both durable snapshots advance after the gated scan read them but
        // before the control reads its newer decision metadata.
        let newer = commit(42);
        for kind in [
            hfdrive_state::BaselineKind::Observed,
            hfdrive_state::BaselineKind::Published,
            hfdrive_state::BaselineKind::Applied,
        ] {
            fixture
                .account
                .set_baseline(fixture.connection, kind, Some(newer))
                .await
                .unwrap();
        }
        fixture
            .account
            .begin_scan(
                fixture.connection,
                "status-baseline-volume".to_owned(),
                "status-baseline-journal".to_owned(),
            )
            .await
            .unwrap();
        let generation = fixture
            .account
            .complete_scan(fixture.connection, Some(7))
            .await
            .unwrap()
            .scan_epoch;
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        fixture
            .provider
            .publish_connection_control(record)
            .await
            .unwrap();

        release_tx.send(()).unwrap();
        let merged = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("the gated scan finishes")
            .unwrap()
            .unwrap();
        assert_eq!(merged.observed_commit, Some(*newer.as_uuid()));
        assert_eq!(merged.published_commit, Some(*newer.as_uuid()));
        assert_eq!(merged.applied_commit, Some(*newer.as_uuid()));
        assert_eq!(merged.observed_generation, Some(generation));
        assert_eq!(
            fixture.status(),
            merged,
            "the watch retains the same newer control metadata"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn interleaved_status_reads_keep_baseline_and_epoch_observation_order() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.reservation_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let older = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("older atomic baseline/epoch read completes")
            .unwrap();

        // These writes land between the two status reads. The newer reader gets
        // one joined snapshot; releasing the older reader must not combine its
        // earlier baseline with a later epoch or stamp it after this wait.
        let newer_commit = commit(42);
        for kind in [
            hfdrive_state::BaselineKind::Observed,
            hfdrive_state::BaselineKind::Published,
            hfdrive_state::BaselineKind::Applied,
        ] {
            fixture
                .account
                .set_baseline(fixture.connection, kind, Some(newer_commit))
                .await
                .unwrap();
        }
        fixture
            .account
            .begin_scan(
                fixture.connection,
                "interleaved-status-volume".to_owned(),
                "interleaved-status-journal".to_owned(),
            )
            .await
            .unwrap();
        let generation = fixture
            .account
            .complete_scan(fixture.connection, Some(9))
            .await
            .unwrap()
            .scan_epoch;
        let newer = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(newer.observed_commit, Some(*newer_commit.as_uuid()));
        assert_eq!(newer.observed_generation, Some(generation));

        release_tx.send(()).unwrap();
        let merged = tokio::time::timeout(std::time::Duration::from_secs(2), older)
            .await
            .expect("older observation merges in actual read order")
            .unwrap()
            .unwrap();
        assert_eq!(merged.observed_commit, Some(*newer_commit.as_uuid()));
        assert_eq!(merged.published_commit, Some(*newer_commit.as_uuid()));
        assert_eq!(merged.applied_commit, Some(*newer_commit.as_uuid()));
        assert_eq!(merged.observed_generation, Some(generation));
        fixture.close().await;
    }

    #[tokio::test]
    async fn failed_resume_commit_keeps_held_scan_and_subscribers_paused() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        for kind in [
            hfdrive_state::BaselineKind::Observed,
            hfdrive_state::BaselineKind::Applied,
        ] {
            fixture
                .account
                .set_baseline(fixture.connection, kind, Some(commit(1)))
                .await
                .unwrap();
        }
        let ResponseResult::Pause(_) = fixture.request(true).await else {
            panic!("pause reply");
        };
        let profile = fixture.provider.current_account().unwrap();
        let key = fixture.account.account_key();
        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(key).database()).unwrap();
        raw.execute(
            &format!(
                "CREATE TRIGGER fail_resume_commit_status BEFORE UPDATE ON settings \
                 WHEN NEW.scope_id = 'connection/{}/paused' \
                 BEGIN SELECT RAISE(ABORT, 'injected resume commit failure'); END",
                fixture.connection,
            ),
            [],
        )
        .unwrap();

        // Hold the real bulk resume between its tentative engine effect and
        // durable commit. The scan observes that actual transition before the
        // settings failure rolls it back.
        let (resume_reached_tx, resume_reached_rx) = tokio::sync::oneshot::channel();
        let (resume_release_tx, resume_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.admission_gate.lock().unwrap() =
            Some((resume_reached_tx, resume_release_rx));
        let resuming_provider = fixture.provider.clone();
        let resume = tokio::spawn(async move {
            resuming_provider
                .set_connections_paused_for(&profile, None, false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), resume_reached_rx)
            .await
            .expect("real resume reaches its tentative transition")
            .unwrap();
        assert!(
            !fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("scan captures transient resumed health")
            .unwrap();
        resume_release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("failed resume rolls back")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Internal);
        assert!(
            fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        let (_, mut receiver) = fixture.provider.subscribe();

        release_tx.send(()).unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("held scan finishes")
            .unwrap()
            .unwrap();
        assert_eq!(status.state, ConnectionState::WriteSyncPaused);
        assert_eq!(fixture.status().state, ConnectionState::WriteSyncPaused);
        assert_eq!(
            receiver.borrow_and_update().connections[0].state,
            ConnectionState::WriteSyncPaused,
            "no uncommitted resume reaches subscribers",
        );
        raw.execute("DROP TRIGGER fail_resume_commit_status", [])
            .unwrap();
        drop(raw);
        fixture.close().await;
    }

    #[tokio::test]
    async fn failed_resume_of_memory_only_pause_keeps_held_scan_paused() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        for kind in [
            hfdrive_state::BaselineKind::Observed,
            hfdrive_state::BaselineKind::Applied,
        ] {
            fixture
                .account
                .set_baseline(fixture.connection, kind, Some(commit(1)))
                .await
                .unwrap();
        }
        // This pause exists only in the runtime's in-memory health channel;
        // deliberately do not create a durable pause settings row.
        fixture.runtime.as_ref().unwrap().pause();
        let paused = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(paused.state, ConnectionState::WriteSyncPaused);
        let profile = fixture.provider.current_account().unwrap();
        let key = fixture.account.account_key();
        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(key).database()).unwrap();
        raw.execute(
            &format!(
                "CREATE TRIGGER fail_memory_resume_commit_status BEFORE INSERT ON settings \
                 WHEN NEW.scope_id = 'connection/{}/paused' \
                 BEGIN SELECT RAISE(ABORT, 'injected memory-only resume commit failure'); END",
                fixture.connection,
            ),
            [],
        )
        .unwrap();

        // A bulk resume has a real post-resume/pre-commit gate. Hold that
        // actual transition rather than manufacturing running health without
        // the begin fence, then let its durable commit fail and roll back.
        let (resume_reached_tx, resume_reached_rx) = tokio::sync::oneshot::channel();
        let (resume_release_tx, resume_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.admission_gate.lock().unwrap() =
            Some((resume_reached_tx, resume_release_rx));
        let resuming_provider = fixture.provider.clone();
        let resume = tokio::spawn(async move {
            resuming_provider
                .set_connections_paused_for(&profile, None, false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), resume_reached_rx)
            .await
            .expect("real resume reaches its tentative transition")
            .unwrap();
        assert!(
            !fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("scan captures transient memory-only resumed health")
            .unwrap();
        resume_release_tx.send(()).unwrap();
        let failure = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("failed resume rolls back")
            .unwrap()
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Internal);
        assert!(
            fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        let (_, mut receiver) = fixture.provider.subscribe();

        release_tx.send(()).unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("held memory-only scan finishes")
            .unwrap()
            .unwrap();
        assert_eq!(status.state, ConnectionState::WriteSyncPaused);
        assert_eq!(fixture.status().state, ConnectionState::WriteSyncPaused);
        assert_eq!(
            receiver.borrow_and_update().connections[0].state,
            ConnectionState::WriteSyncPaused
        );
        raw.execute("DROP TRIGGER fail_memory_resume_commit_status", [])
            .unwrap();
        drop(raw);
        fixture.close().await;
    }

    #[tokio::test]
    async fn repair_quiesce_observation_does_not_fence_later_scans_paused() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture.runtime.as_ref().unwrap().pause();
        let quiesced = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(quiesced.state, ConnectionState::WriteSyncPaused);

        // Repair restores the pre-quiesce running state without rewriting the
        // durable pause setting or publishing a resume control. The next real
        // health observation therefore owns the state, not the displayed pause.
        fixture.runtime.as_ref().unwrap().resume();
        for _ in 0..2 {
            let running = fixture
                .provider
                .connection_status(fixture.connection)
                .await
                .unwrap();
            assert_ne!(running.state, ConnectionState::WriteSyncPaused);
            assert!(
                !fixture
                    .provider
                    .lock_status_publication()
                    .evidence
                    .get(&fixture.connection)
                    .unwrap()
                    .resume_in_flight
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn failed_redundant_resume_with_paused_history_keeps_running_drive() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture.runtime.as_ref().unwrap().pause();
        let paused = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(paused.state, ConnectionState::WriteSyncPaused);
        fixture.runtime.as_ref().unwrap().resume();

        let profile = fixture.provider.current_account().unwrap();
        let key = fixture.account.account_key();
        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(key).database()).unwrap();
        for event in ["INSERT", "UPDATE"] {
            raw.execute(
                &format!(
                    "CREATE TRIGGER fail_redundant_resume_{} BEFORE {} ON settings \
                     WHEN NEW.scope_id = 'connection/{}/paused' \
                     BEGIN SELECT RAISE(ABORT, 'injected redundant resume failure'); END",
                    event.to_lowercase(),
                    event,
                    fixture.connection,
                ),
                [],
            )
            .unwrap();
        }
        let failure = fixture
            .provider
            .set_connections_paused_for(&profile, Some(*fixture.connection.as_uuid()), false)
            .await
            .unwrap_err();
        assert_eq!(failure.code, wire::ProtocolErrorCode::Internal);
        assert!(
            !fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        for event in ["insert", "update"] {
            raw.execute(&format!("DROP TRIGGER fail_redundant_resume_{event}"), [])
                .unwrap();
        }
        drop(raw);
        fixture.close().await;
    }

    #[tokio::test]
    async fn control_reply_merges_continuous_scan_measurements_without_restart() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_reply_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let control_provider = fixture.provider.clone();
        let connection = fixture.connection;
        let mut control = tokio::spawn(async move {
            control_provider
                .dispatch(
                    Request::Pause(wire::PauseRequest {
                        operation_id: Uuid::new_v4(),
                        connection_id: Some(*connection.as_uuid()),
                    }),
                    CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("control projection reaches its publication barrier")
            .unwrap();

        let mut latest = None;
        for bytes in [
            b"first completed scan".as_slice(),
            b"second completed scan".as_slice(),
        ] {
            std::fs::write(fixture.root.join("continuous.txt"), bytes).unwrap();
            latest = Some(
                fixture
                    .provider
                    .connection_status(fixture.connection)
                    .await
                    .unwrap(),
            );
        }
        let latest = latest.unwrap();
        let (retry_reached_tx, retry_reached_rx) = tokio::sync::oneshot::channel();
        let (retry_release_tx, retry_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.reservation_gate.lock().unwrap() =
            Some((retry_reached_tx, retry_release_rx));
        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::select! {
                reached = retry_reached_rx => {
                    reached.unwrap();
                    let _ = retry_release_tx.send(());
                    panic!("control restarted its projection after newer measurements");
                }
                reply = &mut control => reply.unwrap(),
            }
        })
        .await
        .expect("committed control does not restart behind continuous scans");
        fixture.provider.reservation_gate.lock().unwrap().take();
        let ResponseResult::Pause(_) = reply.result.unwrap() else {
            panic!("pause reply");
        };
        let published = fixture.status();
        assert_eq!(published.state, ConnectionState::WriteSyncPaused);
        assert_eq!(published.local_bytes, latest.local_bytes);
        assert_eq!(published.updated_at, latest.updated_at);
        fixture.close().await;
    }

    #[tokio::test]
    async fn executing_aggregate_read_does_not_delay_pause_reply_or_event() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture.provider.connection_statuses().await.unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_counts_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let reading_provider = fixture.provider.clone();
        let read = tokio::spawn(async move {
            reading_provider
                .dispatch(
                    Request::GetStatus(wire::GetStatusRequest {}),
                    CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("aggregate query starts on its isolated worker")
            .unwrap();
        let (_, mut receiver) = fixture.provider.subscribe();

        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), fixture.request(true))
            .await
            .expect("pause reply does not await the executing count");
        let ResponseResult::Pause(result) = reply else {
            panic!("pause reply");
        };
        assert_eq!(
            result.paused_connection_ids,
            vec![*fixture.connection.as_uuid()]
        );
        let paused = next_status_snapshot(&mut receiver).await;
        assert_eq!(
            paused.connections[0].state,
            ConnectionState::WriteSyncPaused
        );

        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), read)
            .await
            .expect("released status read finishes")
            .unwrap();
        let ResponseResult::GetStatus(reply) = reply.result.unwrap() else {
            panic!("status reply");
        };
        assert_eq!(reply.connections[0].state, ConnectionState::WriteSyncPaused);
        fixture.close().await;
    }

    #[tokio::test]
    async fn overlapping_cold_scan_reader_retirement_does_not_block_control_publication() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        let revision1 = fixture
            .provider
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let reader1 = fixture
            .provider
            .open_aggregate_reader(fixture.account.account_key())
            .await
            .unwrap();
        let projected1 = fixture
            .provider
            .project_connection(
                record.clone(),
                ProjectionEvidence::Scan,
                revision1,
                Some(&reader1),
            )
            .await
            .unwrap();
        drop(reader1);
        let revision2 = fixture
            .provider
            .status_revision
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let reader2 = fixture
            .provider
            .open_aggregate_reader(fixture.account.account_key())
            .await
            .unwrap();
        let projected2 = fixture
            .provider
            .project_connection(record, ProjectionEvidence::Scan, revision2, Some(&reader2))
            .await
            .unwrap();
        drop(reader2);

        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute_batch("BEGIN").unwrap();
        let _: i64 = raw
            .query_row("SELECT COUNT(*) FROM local_observations", [], |row| {
                row.get(0)
            })
            .unwrap();
        let merge_provider = fixture.provider.clone();
        let connection = fixture.connection;
        let (merged_tx, merged_rx) = tokio::sync::oneshot::channel();
        let merge = tokio::spawn(async move {
            let mut retired = RetiredReaders::empty();
            {
                let mut publication = merge_provider.lock_status_publication();
                let current = merge_scanned_connections(
                    &mut publication,
                    revision2,
                    &[],
                    vec![(connection, projected2)],
                    false,
                    &mut retired,
                );
                let _ = merge_scanned_connections(
                    &mut publication,
                    revision1,
                    &current,
                    vec![(connection, projected1)],
                    false,
                    &mut retired,
                );
            }
            let _ = merged_tx.send(());
            retired.close().await;
        });
        if tokio::time::timeout(std::time::Duration::from_secs(2), merged_rx)
            .await
            .is_err()
        {
            raw.execute_batch("ROLLBACK").unwrap();
            drop(raw);
            let _ = merge.await;
            panic!("discarded cold reader was dropped under the publication lock");
        }

        // The older cold projection's reader is now closing outside the lock.
        // A committed control still publishes while its WAL checkpoint is held.
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), fixture.request(true))
            .await
            .expect("control publication is independent of retired reader close");
        let ResponseResult::Pause(_) = reply else {
            panic!("pause reply");
        };
        assert_eq!(fixture.status().state, ConnectionState::WriteSyncPaused);
        raw.execute_batch("ROLLBACK").unwrap();
        drop(raw);
        tokio::time::timeout(std::time::Duration::from_secs(2), merge)
            .await
            .expect("retired reader closes after WAL release")
            .unwrap();
        fixture.close().await;
    }

    #[tokio::test]
    async fn held_sql_read_does_not_run_reader_teardown_on_pause_or_account_switch_path() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let paths = hfdrive_state::StatePaths::new(fixture.directory.path().join("state"));
        let raw =
            rusqlite::Connection::open(paths.account(fixture.account.account_key()).database())
                .unwrap();
        raw.execute_batch("BEGIN").unwrap();
        let _: i64 = raw
            .query_row("SELECT COUNT(*) FROM local_observations", [], |row| {
                row.get(0)
            })
            .unwrap();

        // Both requests use the retained read worker while a real SQLite read
        // transaction remains open. Neither request may tear it down and run a
        // WAL checkpoint before the following control write.
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let first_reader = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&fixture.connection)
            .unwrap()
            .aggregate_reader
            .clone()
            .unwrap();
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let second_reader = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&fixture.connection)
            .unwrap()
            .aggregate_reader
            .clone()
            .unwrap();
        assert!(Arc::ptr_eq(&first_reader, &second_reader));
        let (_, mut receiver) = fixture.provider.subscribe();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), fixture.request(true))
            .await
            .expect("pause does not await aggregate reader teardown");
        let ResponseResult::Pause(_) = reply else {
            panic!("pause reply");
        };
        let paused = next_status_snapshot(&mut receiver).await;
        assert_eq!(
            paused.connections[0].state,
            ConnectionState::WriteSyncPaused
        );

        // An account switch retires this account's cached readers. The
        // retirement moves them out under the publication lock but closes and
        // joins them outside it: while the held WAL read still blocks the
        // retired reader's checkpoint, the account publication itself lands
        // and the publication lock stays free for other status work.
        drop(first_reader);
        drop(second_reader);
        let b_key = AccountKey::from_subject("https://huggingface.co", "status-held-wal-account-b");
        let b_account = wire::AccountStatus {
            state: wire::AuthenticationState::SignedIn,
            profile: Some(wire::AccountProfile {
                account_key: b_key.to_string(),
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-held-wal-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                display_name: "fixture-person".to_owned(),
                avatar_url: None,
                granted_scopes: Some(vec!["openid".to_owned()]),
            }),
            login: None,
            last_error: None,
        };
        let switch_provider = fixture.provider.clone();
        let switch = tokio::spawn(async move { switch_provider.publish_account(b_account).await });
        let switched = next_status_snapshot(&mut receiver).await;
        assert_eq!(
            switched
                .account
                .profile
                .as_ref()
                .map(|profile| profile.account_key.clone()),
            Some(b_key.to_string()),
            "the account publication lands while the retired reader's close waits on the held WAL read",
        );
        assert!(
            fixture.provider.status_publication.try_lock().is_ok(),
            "the publication lock is free while the retired reader closes outside it",
        );

        raw.execute_batch("ROLLBACK").unwrap();
        drop(raw);
        // The switch completes only once its retired reader was closed and
        // joined outside the publication lock.
        tokio::time::timeout(std::time::Duration::from_secs(2), switch)
            .await
            .expect("the account switch closes its retired reader")
            .unwrap()
            .unwrap();
        fixture.close().await;
    }

    #[tokio::test]
    async fn held_sql_read_does_not_block_last_drive_tombstone() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        fixture
            .account
            .remove_connection(fixture.connection)
            .await
            .unwrap();
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute_batch("BEGIN").unwrap();
        let _: i64 = raw
            .query_row("SELECT COUNT(*) FROM local_observations", [], |row| {
                row.get(0)
            })
            .unwrap();
        let (_, mut receiver) = fixture.provider.subscribe();
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move { scanning_provider.connection_statuses().await });

        // Removing the final row evicts its cached aggregate reader. The empty
        // inventory is published before that reader's WAL checkpoint is joined.
        let snapshot = next_status_snapshot(&mut receiver).await;
        assert!(snapshot.connections.is_empty());
        assert!(fixture.provider.status_publication.try_lock().is_ok());
        raw.execute_batch("ROLLBACK").unwrap();
        drop(raw);
        let statuses = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("last-drive removal finishes after WAL release")
            .unwrap()
            .unwrap();
        assert!(statuses.is_empty());
        fixture.close().await;
    }

    #[tokio::test]
    async fn connect_result_measurement_survives_pause_without_get_status() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        std::fs::write(
            fixture.root.join("measured.txt"),
            b"single connection bytes",
        )
        .unwrap();
        let measured = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(
            measured.local_bytes,
            b"single connection bytes".len() as u64
        );
        assert!(!measured.updated_at.is_empty());
        let (_, mut receiver) = fixture.provider.subscribe();

        let ResponseResult::Pause(_) = fixture.request(true).await else {
            panic!("pause reply");
        };
        let paused = next_status_snapshot(&mut receiver).await;
        let target = &paused.connections[0];
        assert_eq!(target.state, ConnectionState::WriteSyncPaused);
        assert_eq!(target.local_bytes, measured.local_bytes);
        assert_eq!(target.hydration, measured.hydration);
        assert_eq!(target.updated_at, measured.updated_at);
        assert_eq!(target.pending_files, measured.pending_files);
        assert_eq!(target.conflict_files, measured.conflict_files);
        assert_eq!(target.pending_upload_bytes, measured.pending_upload_bytes);
        assert!(
            target
                .last_error
                .as_ref()
                .is_none_or(|error| { !error.message.contains("counters") }),
            "the single reply cached completed aggregates, not display zeroes"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn verified_b_measurement_and_queued_pause_survive_watch_catch_up_without_rescan() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let a_snapshot = fixture.provider.status.borrow().clone();
        let a_record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();

        let b_key =
            AccountKey::from_subject("https://huggingface.co", "status-lagging-watch-account-b");
        fixture
            .provider
            .state
            .record_account(hfdrive_state::AccountRecord {
                account_key: b_key,
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-lagging-watch-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                credential_ref: hfdrive_state::CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: hfdrive_state::AccountStatus::Active,
            })
            .await
            .unwrap();
        let mut b_binding = a_record.binding.clone();
        b_binding.account_key = b_key;
        b_binding.workspace_id = hfdrive_core::ids::WorkspaceId::new();
        b_binding.bucket.bucket_id =
            hfdrive_core::storage::BucketId::new("status-lagging-watch-b".to_owned()).unwrap();
        b_binding.bucket.bucket_name =
            hfdrive_core::storage::BucketName::new("status-lagging-watch-b".to_owned()).unwrap();
        let b_root = fixture.directory.path().join("account-b-lagging-watch");
        std::fs::create_dir(&b_root).unwrap();
        std::fs::write(b_root.join("verified-b.txt"), b"verified B bytes").unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(hfdrive_state::SetupDraft {
                operation_id: hfdrive_core::ids::OperationId::new(),
                account_key: b_key,
                binding: b_binding,
                initialize: false,
            })
            .await
            .unwrap();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "root_item_id": hfdrive_core::ids::ItemId::new().to_string(),
                    "visibility": "private",
                }),
                b_root.clone(),
                hfdrive_state::ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        fixture
            .provider
            .state
            .finalize_setup(setup.setup_id)
            .await
            .unwrap();

        // Authentication has advanced to B, but the account watch still has
        // A's exact snapshot. The direct single-connection result must be B's
        // verified measurement, not A's row or a spurious NotFound.
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-lagging-watch-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        let measured = fixture
            .provider
            .connection_status(setup.connection_id)
            .await
            .unwrap();
        assert_eq!(measured.connection_id, *setup.connection_id.as_uuid());
        assert_eq!(measured.root_path, b_root.to_str().unwrap());
        assert_eq!(measured.local_bytes, b"verified B bytes".len() as u64);
        assert!(!measured.updated_at.is_empty());

        let watch = fixture.provider.status.borrow();
        assert_eq!(watch.sequence, a_snapshot.sequence);
        assert_eq!(watch.account, a_snapshot.account);
        assert_eq!(watch.connections, a_snapshot.connections);
        assert!(
            watch
                .connections
                .iter()
                .all(|status| status.connection_id != *setup.connection_id.as_uuid())
        );
        drop(watch);
        assert_eq!(
            fixture
                .provider
                .lock_status_publication()
                .evidence
                .get(&setup.connection_id)
                .and_then(|cached| cached.account_key),
            Some(b_key),
        );

        // Queue B's committed pause while A is still published. Replaying that
        // control after the identity change must consume B's retained evidence,
        // not discard it with A's cache and not require another filesystem scan.
        let b_record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == setup.connection_id)
            .unwrap();
        fixture
            .provider
            .state
            .open_account(b_key)
            .await
            .unwrap()
            .set_settings(
                format!("connection/{}/paused", setup.connection_id),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        fixture
            .provider
            .publish_connection_control(b_record)
            .await
            .unwrap();
        assert!(
            fixture
                .provider
                .lock_status_publication()
                .pending_controls
                .get(&b_key)
                .is_some_and(|records| records.len() == 1)
        );
        let scans_before_publish = fixture.provider.status_scan_count.load(Ordering::Acquire);
        let b_account = wire::AccountStatus {
            state: wire::AuthenticationState::SignedIn,
            profile: Some(wire::AccountProfile {
                account_key: b_key.to_string(),
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-lagging-watch-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                display_name: "fixture-person".to_owned(),
                avatar_url: None,
                granted_scopes: Some(vec!["openid".to_owned()]),
            }),
            login: None,
            last_error: None,
        };
        fixture.provider.publish_account(b_account).await.unwrap();
        let caught_up = fixture
            .provider
            .status
            .borrow()
            .connections
            .iter()
            .find(|status| status.connection_id == *setup.connection_id.as_uuid())
            .unwrap()
            .clone();
        assert_eq!(caught_up.local_bytes, measured.local_bytes);
        assert_eq!(caught_up.updated_at, measured.updated_at);
        assert_eq!(
            fixture.provider.status_scan_count.load(Ordering::Acquire),
            scans_before_publish,
            "the queued control replays from verified B evidence without a rescan"
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn verified_b_scan_merges_after_watch_clears_rows() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let a_record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        let b_key =
            AccountKey::from_subject("https://huggingface.co", "status-catch-up-retry-account-b");
        fixture
            .provider
            .state
            .record_account(hfdrive_state::AccountRecord {
                account_key: b_key,
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-catch-up-retry-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                credential_ref: hfdrive_state::CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: hfdrive_state::AccountStatus::Active,
            })
            .await
            .unwrap();
        let mut b_binding = a_record.binding.clone();
        b_binding.account_key = b_key;
        b_binding.workspace_id = hfdrive_core::ids::WorkspaceId::new();
        b_binding.bucket.bucket_id =
            hfdrive_core::storage::BucketId::new("status-catch-up-retry-b".to_owned()).unwrap();
        b_binding.bucket.bucket_name =
            hfdrive_core::storage::BucketName::new("status-catch-up-retry-b".to_owned()).unwrap();
        let b_root = fixture.directory.path().join("account-b-catch-up-retry");
        std::fs::create_dir(&b_root).unwrap();
        std::fs::write(b_root.join("verified-b.txt"), b"verified B bytes").unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(hfdrive_state::SetupDraft {
                operation_id: hfdrive_core::ids::OperationId::new(),
                account_key: b_key,
                binding: b_binding,
                initialize: false,
            })
            .await
            .unwrap();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "root_item_id": hfdrive_core::ids::ItemId::new().to_string(),
                    "visibility": "private",
                }),
                b_root.clone(),
                hfdrive_state::ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        fixture
            .provider
            .state
            .finalize_setup(setup.setup_id)
            .await
            .unwrap();
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-catch-up-retry-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(setup.connection_id)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("B scan reaches its residency gate")
            .unwrap();
        let b_account = wire::AccountStatus {
            state: wire::AuthenticationState::SignedIn,
            profile: Some(wire::AccountProfile {
                account_key: b_key.to_string(),
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-catch-up-retry-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                display_name: "fixture-person".to_owned(),
                avatar_url: None,
                granted_scopes: Some(vec!["openid".to_owned()]),
            }),
            login: None,
            last_error: None,
        };
        // This publication clears A's rows and advances the generation while
        // the verified B measurement is still in flight.
        fixture.provider.publish_account(b_account).await.unwrap();
        release_tx.send(()).unwrap();
        let measured = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("B scan merges against the caught-up generation")
            .unwrap()
            .unwrap();
        assert_eq!(measured.connection_id, *setup.connection_id.as_uuid());
        assert_eq!(measured.local_bytes, b"verified B bytes".len() as u64);
        assert_eq!(
            fixture.provider.status.borrow().connections[0].connection_id,
            *setup.connection_id.as_uuid()
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn delayed_manual_sql_reply_cannot_republish_withdrawn_delete() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture
            .account
            .insert_path_agreement(manual_row(
                fixture.connection,
                fixture.workspace,
                fixture.root_item,
                1,
                Some(crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned()),
            ))
            .await
            .unwrap();
        let ResponseResult::Pause(_) = fixture.request(true).await else {
            panic!("pause reply");
        };

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *MANUAL_OBSERVATION_GATE.lock().unwrap() =
            Some((fixture.connection, reached_tx, release_rx));
        let control_provider = fixture.provider.clone();
        let connection = fixture.connection;
        let resume = tokio::spawn(async move {
            control_provider
                .dispatch(
                    Request::Resume(wire::ResumeRequest {
                        operation_id: Uuid::new_v4(),
                        connection_id: Some(*connection.as_uuid()),
                    }),
                    CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("resume holds the withdrawn instruction before publication")
            .unwrap();

        fixture
            .account
            .update_path_agreement(
                manual_row(
                    fixture.connection,
                    fixture.workspace,
                    fixture.root_item,
                    2,
                    None,
                ),
                1,
            )
            .await
            .unwrap();
        let scanned = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert!(
            scanned
                .last_error
                .as_ref()
                .is_none_or(|error| { !error.message.contains(manual_instruction()) }),
            "the scan publishes the withdrawal"
        );

        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("delayed resume finishes")
            .unwrap();
        let ResponseResult::Resume(_) = reply.result.unwrap() else {
            panic!("resume reply");
        };
        let published = fixture.status();
        assert!(
            published
                .last_error
                .as_ref()
                .is_none_or(|error| { !error.message.contains(manual_instruction()) }),
            "the delayed control rebuilds from the winning manual observation: {}",
            published
                .last_error
                .map(|error| error.message)
                .unwrap_or_default()
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn committed_resume_survives_control_projection_failure() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let ResponseResult::Pause(_) = fixture.request(true).await else {
            panic!("pause reply");
        };
        fixture
            .account
            .insert_path_agreement(manual_row(
                fixture.connection,
                fixture.workspace,
                fixture.root_item,
                1,
                Some(crate::sync::ordinary_work::MANUAL_DELETE_PATH.to_owned()),
            ))
            .await
            .unwrap();
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            "UPDATE path_agreements SET record_json = json_set(record_json, '$.binding', '{}') WHERE connection_id = ?1",
            rusqlite::params![fixture.connection.as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);

        // The durable resume succeeds, then its control projection fails while
        // decoding the injected manual record. The request still reports the
        // committed runtime resume; importantly, its fence is already settled.
        let ResponseResult::Resume(_) = fixture.request(false).await else {
            panic!("resume reply");
        };
        assert!(
            !fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );
        assert!(
            !fixture
                .provider
                .lock_status_publication()
                .evidence
                .get(&fixture.connection)
                .unwrap()
                .resume_in_flight,
            "the durable commit, not the failed projection, settles the fence"
        );

        let settled = manual_row(
            fixture.connection,
            fixture.workspace,
            fixture.root_item,
            2,
            None,
        );
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            "UPDATE path_agreements SET record_json = ?2, revision = ?3 WHERE connection_id = ?1",
            rusqlite::params![
                fixture.connection.as_bytes().as_slice(),
                settled.record_json.as_str(),
                i64::try_from(settled.revision).unwrap(),
            ],
        )
        .unwrap();
        drop(raw);
        let status = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_ne!(status.state, ConnectionState::WriteSyncPaused);
        fixture.close().await;
    }

    #[tokio::test]
    async fn rollback_between_health_and_fence_recomputes_paused_health() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        fixture.runtime.as_ref().unwrap().pause();
        let paused = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(paused.state, ConnectionState::WriteSyncPaused);
        let profile = fixture.provider.current_account().unwrap();
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            &format!(
                "CREATE TRIGGER fail_health_fence_resume BEFORE INSERT ON settings \
                 WHEN NEW.scope_id = 'connection/{}/paused' \
                 BEGIN SELECT RAISE(ABORT, 'injected health fence rollback'); END",
                fixture.connection,
            ),
            [],
        )
        .unwrap();

        let (resume_reached_tx, resume_reached_rx) = tokio::sync::oneshot::channel();
        let (resume_release_tx, resume_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.admission_gate.lock().unwrap() =
            Some((resume_reached_tx, resume_release_rx));
        let resuming_provider = fixture.provider.clone();
        let resume = tokio::spawn(async move {
            resuming_provider
                .set_connections_paused_for(&profile, None, false)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), resume_reached_rx)
            .await
            .expect("resume reaches tentative running health")
            .unwrap();

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.reservation_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("scan samples running health before its final fence read")
            .unwrap();
        resume_release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), resume)
            .await
            .expect("failed resume rolls back")
            .unwrap()
            .unwrap_err();
        assert!(
            fixture
                .provider
                .engine
                .as_ref()
                .unwrap()
                .health(fixture.connection)
                .await
                .unwrap()
                .paused
        );

        release_tx.send(()).unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("scan recomputes after rollback")
            .unwrap()
            .unwrap();
        assert_eq!(status.state, ConnectionState::WriteSyncPaused);
        assert_eq!(fixture.status().state, ConnectionState::WriteSyncPaused);
        raw.execute("DROP TRIGGER fail_health_fence_resume", [])
            .unwrap();
        drop(raw);
        fixture.close().await;
    }

    #[tokio::test]
    async fn control_cannot_pair_old_counts_with_newer_cache_revision() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let initial = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(initial.conflict_files, 0);
        let initial_measurement_revision = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&fixture.connection)
            .unwrap()
            .measurement_revision;
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();

        // The control captures the old counters, then stops immediately before
        // its second cache read. A newer scan advances that cache's residency
        // revision and conflict count while the control is held.
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.reservation_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let control_provider = fixture.provider.clone();
        let control =
            tokio::spawn(async move { control_provider.publish_connection_control(record).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("control holds its old counters before the second cache read")
            .unwrap();

        let file = hfdrive_core::ids::ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: file,
                parent_id: Some(fixture.root_item),
                name: "new-conflict.txt".to_owned(),
                name_key: "new-conflict.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: hfdrive_core::ids::OperationId::new(),
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        fixture
            .account
            .record_conflict(hfdrive_state::ConflictRecord {
                connection_id: fixture.connection,
                conflict_id: hfdrive_core::ids::ConflictId::new(),
                item_id: file,
                competing_ops: vec![
                    hfdrive_core::ids::OperationId::new(),
                    hfdrive_core::ids::OperationId::new(),
                ],
                revisions_json: serde_json::json!({}),
                original_names: vec!["new-conflict.txt".to_owned()],
                resolution_state: hfdrive_state::ConflictResolution::Unresolved,
                detected_at_ms: None,
            })
            .await
            .unwrap();
        let newer = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(newer.conflict_files, 1);
        assert_eq!(newer.state, ConnectionState::Conflict);
        let newer_measurement_revision = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&fixture.connection)
            .unwrap()
            .measurement_revision;
        assert!(newer_measurement_revision > initial_measurement_revision);

        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), control)
            .await
            .expect("held control finishes")
            .unwrap()
            .unwrap();
        let published = fixture.status();
        assert_eq!(published.conflict_files, 1);
        assert_eq!(published.state, ConnectionState::Conflict);
        assert_eq!(
            fixture
                .provider
                .lock_status_publication()
                .evidence
                .get(&fixture.connection)
                .unwrap()
                .measurement_revision,
            newer_measurement_revision
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn delayed_clean_aggregate_reply_cannot_restore_up_to_date_after_conflict() {
        let fixture = StatusFixture::open().await;
        // The pump-only test runtime has no local observer, so health()
        // correctly reports a work error and can never project UpToDate.
        // Supply healthy control evidence while keeping the aggregate reads,
        // residency scan, and merge barrier real.
        fixture
            .provider
            .lock_status_publication()
            .published_control
            .insert(
                fixture.connection,
                PublishedControl {
                    revision: u64::MAX,
                    root_observation_revision: 0,
                    baseline_observation_revision: 0,
                    observed_generation: None,
                    counts_current: true,
                    decision: test_decision(wire::CapabilityState::ReadOnly),
                    capability: wire::CapabilityState::ReadOnly,
                    root_available: false,
                    unavailable_projection: Projection::offline(
                        wire::ProtocolErrorCode::LocalRootInvalid,
                        "the synthetic healthy control has no root observation",
                    ),
                },
            );
        // The shared fixture intentionally starts without an applied commit,
        // which correctly projects Offline. Reconcile it explicitly so this
        // regression exercises a stale clean reply restoring UpToDate.
        fixture
            .account
            .set_baseline(
                fixture.connection,
                hfdrive_state::BaselineKind::Applied,
                Some(commit(1)),
            )
            .await
            .unwrap();
        let initial = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(initial.state, ConnectionState::UpToDate);

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *AGGREGATE_OBSERVATION_GATE.lock().unwrap() =
            Some((fixture.connection, reached_tx, release_rx));
        let older_provider = fixture.provider.clone();
        let connection = fixture.connection;
        let older = tokio::spawn(async move { older_provider.connection_status(connection).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("older clean aggregate reply is stamped and held")
            .unwrap();

        let file = hfdrive_core::ids::ItemId::new();
        fixture
            .account
            .upsert_item(hfdrive_state::ItemRecord {
                connection_id: fixture.connection,
                item_id: file,
                parent_id: Some(fixture.root_item),
                name: "aggregate-race-conflict.txt".to_owned(),
                name_key: "aggregate-race-conflict.txt".to_owned(),
                kind: hfdrive_state::ItemKind::File,
                revision: hfdrive_core::ids::OperationId::new(),
                content_version_id: None,
                deleted: false,
                metadata_json: serde_json::json!({}),
            })
            .await
            .unwrap();
        fixture
            .account
            .record_conflict(hfdrive_state::ConflictRecord {
                connection_id: fixture.connection,
                conflict_id: hfdrive_core::ids::ConflictId::new(),
                item_id: file,
                competing_ops: vec![
                    hfdrive_core::ids::OperationId::new(),
                    hfdrive_core::ids::OperationId::new(),
                ],
                revisions_json: serde_json::json!({}),
                original_names: vec!["aggregate-race-conflict.txt".to_owned()],
                resolution_state: hfdrive_state::ConflictResolution::Unresolved,
                detected_at_ms: None,
            })
            .await
            .unwrap();
        let newer = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(newer.state, ConnectionState::Conflict);
        assert_eq!(newer.conflict_files, 1);

        release_tx.send(()).unwrap();
        let delayed = tokio::time::timeout(std::time::Duration::from_secs(2), older)
            .await
            .expect("delayed clean aggregate reply finishes")
            .unwrap()
            .unwrap();
        assert_eq!(delayed.state, ConnectionState::Conflict);
        assert_eq!(delayed.conflict_files, 1);
        assert_eq!(fixture.status().state, ConnectionState::Conflict);
        assert_eq!(fixture.status().conflict_files, 1);
        fixture.close().await;
    }

    #[tokio::test]
    async fn held_private_pause_cannot_restore_visibility_after_public_rescan() {
        let mut fixture = StatusFixture::open().await;
        fixture.attach_runtime().await;
        let ResponseResult::Pause(_) = fixture.request(true).await else {
            panic!("pause reply");
        };
        assert_eq!(
            fixture.status().bucket.visibility,
            wire::Visibility::Private
        );
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *VISIBILITY_OBSERVATION_GATE.lock().unwrap() =
            Some((fixture.connection, reached_tx, release_rx));
        let control_provider = fixture.provider.clone();
        let control =
            tokio::spawn(async move { control_provider.publish_connection_control(record).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("Private pause projection holds before publication")
            .unwrap();

        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            "UPDATE setup_intents SET preview_json = json_set(COALESCE(preview_json, '{}'), '$.visibility', 'public') WHERE connection_id = ?1",
            rusqlite::params![fixture.connection.as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);
        let reviewed = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(reviewed.state, ConnectionState::WriteSyncPaused);
        assert_eq!(reviewed.bucket.visibility, wire::Visibility::Public);

        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), control)
            .await
            .expect("held Private pause finishes")
            .unwrap()
            .unwrap();
        let published = fixture.status();
        assert_eq!(published.state, ConnectionState::WriteSyncPaused);
        assert_eq!(
            published.bucket.visibility,
            wire::Visibility::Public,
            "the older Private control cannot replace the newer Public review"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn re_reviewed_public_visibility_supersedes_private_connection_config() {
        let fixture = StatusFixture::open().await;
        let initial = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(initial.bucket.visibility, wire::Visibility::Private);
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute(
            "UPDATE setup_intents SET preview_json = json_set(COALESCE(preview_json, '{}'), '$.visibility', 'public') WHERE connection_id = ?1",
            rusqlite::params![fixture.connection.as_bytes().as_slice()],
        )
        .unwrap();
        drop(raw);

        let reviewed = fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        assert_eq!(reviewed.bucket.visibility, wire::Visibility::Public);
        assert!(
            reviewed
                .last_error
                .as_ref()
                .is_none_or(|error| { !error.message.contains(VISIBILITY_EVIDENCE) }),
            "the latest same-binding review is verified visibility evidence"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn empty_inventory_fences_cold_pause_without_cache_or_row() {
        let fixture = StatusFixture::open().await;
        fixture
            .account
            .set_settings(
                format!("connection/{}/paused", fixture.connection),
                serde_json::Value::Bool(true),
                None,
            )
            .await
            .unwrap();
        let record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.reservation_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let control_provider = fixture.provider.clone();
        let control =
            tokio::spawn(async move { control_provider.publish_connection_control(record).await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("cold pause registers latest_control before projection")
            .unwrap();
        assert!(fixture.provider.status.borrow().connections.is_empty());

        fixture
            .account
            .remove_connection(fixture.connection)
            .await
            .unwrap();
        assert!(
            fixture
                .provider
                .connection_statuses()
                .await
                .unwrap()
                .is_empty(),
            "the authoritative empty inventory sees the cold control identity"
        );
        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), control)
            .await
            .expect("fenced pause projection finishes")
            .unwrap()
            .unwrap();
        assert!(
            fixture.provider.status.borrow().connections.is_empty(),
            "the delayed pause cannot resurrect the unlinked row"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn older_inventory_preserves_new_offline_connection_without_measurement() {
        let fixture = StatusFixture::open().await;
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let inventory = tokio::spawn(async move { scanning_provider.connection_statuses().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("older inventory holds on the original drive")
            .unwrap();

        let new_root = fixture.directory.path().join("new-offline-connection");
        let record = fixture
            .add_connection(
                fixture.account.account_key(),
                "status-new-offline-presence",
                new_root.clone(),
            )
            .await;
        std::fs::remove_dir(&new_root).unwrap();
        let offline = fixture
            .provider
            .connection_status(record.connection_id)
            .await
            .unwrap();
        assert_eq!(offline.state, ConnectionState::Offline);
        assert!(
            offline.updated_at.is_empty(),
            "no residency measurement exists"
        );
        assert!(
            fixture
                .provider
                .lock_status_publication()
                .evidence
                .get(&record.connection_id)
                .is_some_and(|cached| {
                    cached.presence_revision > 0 && cached.measurement_revision == 0
                }),
            "registry presence is tracked separately from residency"
        );

        release_tx.send(()).unwrap();
        let merged = tokio::time::timeout(std::time::Duration::from_secs(2), inventory)
            .await
            .expect("older inventory finishes")
            .unwrap()
            .unwrap();
        assert!(
            merged.iter().any(|status| {
                status.connection_id == *record.connection_id.as_uuid()
                    && status.state == ConnectionState::Offline
            }),
            "the older inventory cannot tombstone the newly present offline row"
        );
        assert!(
            fixture
                .provider
                .status
                .borrow()
                .connections
                .iter()
                .any(|status| status.connection_id == *record.connection_id.as_uuid())
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn single_status_rechecks_account_after_held_reader_close() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let old_reader = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get_mut(&fixture.connection)
            .unwrap()
            .aggregate_reader
            .take()
            .unwrap();
        std::fs::write(fixture.root.join("ownership.txt"), b"newer A bytes").unwrap();

        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_counts_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("replacement reader starts its aggregate query")
            .unwrap();
        // The in-flight scan owns reader B. Restore reader A as the cached
        // reader so the merge retires A and awaits its close after publishing.
        fixture
            .provider
            .lock_status_publication()
            .evidence
            .get_mut(&fixture.connection)
            .unwrap()
            .aggregate_reader = Some(old_reader);
        let raw = rusqlite::Connection::open(
            fixture
                .provider
                .paths
                .account(fixture.account.account_key())
                .database(),
        )
        .unwrap();
        raw.execute_batch("BEGIN").unwrap();
        let _: i64 = raw
            .query_row("SELECT COUNT(*) FROM local_observations", [], |row| {
                row.get(0)
            })
            .unwrap();
        let (_, mut receiver) = fixture.provider.subscribe();
        release_tx.send(()).unwrap();
        next_status_snapshot(&mut receiver).await;

        let b_key =
            AccountKey::from_subject("https://huggingface.co", "status-held-close-account-b");
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-held-close-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        raw.execute_batch("ROLLBACK").unwrap();
        drop(raw);
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("held close finishes after WAL release")
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.code,
            wire::ProtocolErrorCode::NotFound,
            "A's published row must not become a success after A→B during close"
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn cold_missing_b_scan_retains_genuine_b_bytes_with_held_wal_reader() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let a_snapshot = fixture.provider.status.borrow().clone();
        let b_key =
            AccountKey::from_subject("https://huggingface.co", "status-overlapping-cold-b-scans");
        fixture
            .provider
            .state
            .record_account(hfdrive_state::AccountRecord {
                account_key: b_key,
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-overlapping-cold-b-scans".to_owned(),
                namespace: "fixture-person".to_owned(),
                credential_ref: hfdrive_state::CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: hfdrive_state::AccountStatus::Active,
            })
            .await
            .unwrap();
        let b_root = fixture.directory.path().join("overlapping-cold-b-root");
        let b_record = fixture
            .add_connection(b_key, "status-overlapping-cold-b", b_root.clone())
            .await;
        std::fs::write(b_root.join("genuine-b.txt"), b"genuine B bytes").unwrap();
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-overlapping-cold-b-scans".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));

        // The first cold B scan completes its real residency read but is held
        // before publication. The second scan therefore also starts cold.
        let (first_reached_tx, first_reached_rx) = tokio::sync::oneshot::channel();
        let (first_release_tx, first_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.admission_gate.lock().unwrap() =
            Some((first_reached_tx, first_release_rx));
        let first_provider = fixture.provider.clone();
        let first = tokio::spawn(async move {
            first_provider
                .connection_status(b_record.connection_id)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), first_reached_rx)
            .await
            .expect("first cold B scan measured genuine bytes")
            .unwrap();
        let (second_reached_tx, second_reached_rx) = tokio::sync::oneshot::channel();
        let (second_release_tx, second_release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() =
            Some((second_reached_tx, second_release_rx));
        let second_provider = fixture.provider.clone();
        let second = tokio::spawn(async move {
            second_provider
                .connection_status(b_record.connection_id)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), second_reached_rx)
            .await
            .expect("second cold B scan captures its initial evidence")
            .unwrap();
        std::fs::remove_dir_all(&b_root).unwrap();

        let raw =
            rusqlite::Connection::open(fixture.provider.paths.account(b_key).database()).unwrap();
        raw.execute_batch("BEGIN").unwrap();
        let _: i64 = raw
            .query_row("SELECT COUNT(*) FROM local_observations", [], |row| {
                row.get(0)
            })
            .unwrap();
        first_release_tx.send(()).unwrap();
        let measured = tokio::time::timeout(std::time::Duration::from_secs(2), first)
            .await
            .expect("genuine B measurement merges while the WAL read is held")
            .unwrap()
            .unwrap();
        assert_eq!(measured.local_bytes, b"genuine B bytes".len() as u64);
        let measured_revision = fixture
            .provider
            .lock_status_publication()
            .evidence
            .get(&b_record.connection_id)
            .unwrap()
            .measurement_revision;

        second_release_tx.send(()).unwrap();
        // Wait until the missing-root merge has retained the genuine measurement
        // and retired its cold reader. Its close is now held by the raw WAL read.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let merged = fixture
                    .provider
                    .lock_status_publication()
                    .evidence
                    .get(&b_record.connection_id)
                    .is_some_and(|cached| {
                        cached.root_available == Some(false)
                            && cached.measurement_revision == measured_revision
                            && cached.residency.as_ref().is_some_and(|residency| {
                                residency.disk.local_bytes == measured.local_bytes
                            })
                    });
                if merged {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("missing B scan reaches retired reader close");
        assert!(fixture.provider.status_publication.try_lock().is_ok());
        raw.execute_batch("ROLLBACK").unwrap();
        drop(raw);
        let missing = tokio::time::timeout(std::time::Duration::from_secs(2), second)
            .await
            .expect("retired cold reader closes after WAL release")
            .unwrap()
            .unwrap();
        assert_eq!(missing.state, ConnectionState::Offline);
        assert_eq!(missing.local_bytes, measured.local_bytes);
        assert_eq!(missing.updated_at, measured.updated_at);
        assert_eq!(fixture.provider.status.borrow().account, a_snapshot.account);
        assert_eq!(
            fixture.provider.status.borrow().connections,
            a_snapshot.connections,
            "the lagging A watch is never overwritten by either direct B result"
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn account_watch_lag_rejects_obsolete_single_status_fallback() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .connection_status(fixture.connection)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("A's single read is held before publication")
            .unwrap();

        let b_key = AccountKey::from_subject(
            "https://huggingface.co",
            "status-obsolete-single-fallback-account-b",
        );
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-obsolete-single-fallback-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("obsolete A request finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::NotFound);
        assert_eq!(
            fixture.provider.status.borrow().connections.len(),
            1,
            "the lagging A watch itself is not rewritten by the rejected fallback"
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn account_watch_lag_rejects_previous_account_full_status_reply() {
        let fixture = StatusFixture::open().await;
        fixture
            .provider
            .connection_status(fixture.connection)
            .await
            .unwrap();
        let a_snapshot = fixture.provider.status.borrow().clone();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move { scanning_provider.connection_statuses().await });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("A's full read holds before its reply")
            .unwrap();

        let b_key = AccountKey::from_subject(
            "https://huggingface.co",
            "status-obsolete-full-reply-account-b",
        );
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-obsolete-full-reply-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        release_tx.send(()).unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("obsolete full reply finishes")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code, wire::ProtocolErrorCode::Busy);
        let watch = fixture.provider.status.borrow();
        assert_eq!(watch.account, a_snapshot.account);
        assert_eq!(watch.connections, a_snapshot.connections);
        assert!(
            watch
                .connections
                .iter()
                .any(|status| status.root_path == fixture.root.to_str().unwrap()),
            "the unchanged A watch remains intact, but was not returned as B's success"
        );
        drop(watch);
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }

    #[tokio::test]
    async fn failing_obsolete_scan_returns_new_account_snapshot() {
        let fixture = StatusFixture::open().await;
        fixture.provider.connection_statuses().await.unwrap();
        let a_root = fixture.root.clone();
        let a_record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == fixture.connection)
            .unwrap();
        let (reached_tx, reached_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        *fixture.provider.status_scan_gate.lock().unwrap() = Some((reached_tx, release_rx));
        *fixture.provider.status_scan_failure.lock().unwrap() = Some(a_root.clone());
        let scanning_provider = fixture.provider.clone();
        let scan = tokio::spawn(async move {
            scanning_provider
                .dispatch(
                    Request::GetStatus(wire::GetStatusRequest {}),
                    CancellationToken::new(),
                )
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), reached_rx)
            .await
            .expect("account A scan reaches its failure gate")
            .unwrap();

        let b_key =
            AccountKey::from_subject("https://huggingface.co", "status-failing-scan-account-b");
        fixture
            .provider
            .state
            .record_account(hfdrive_state::AccountRecord {
                account_key: b_key,
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-failing-scan-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                credential_ref: hfdrive_state::CredentialRef("oauth.hfdcred".to_owned()),
                auth_epoch: 1,
                status: hfdrive_state::AccountStatus::Active,
            })
            .await
            .unwrap();
        let mut b_binding = a_record.binding.clone();
        b_binding.account_key = b_key;
        b_binding.workspace_id = hfdrive_core::ids::WorkspaceId::new();
        b_binding.bucket.bucket_id =
            hfdrive_core::storage::BucketId::new("status-failing-scan-b".to_owned()).unwrap();
        b_binding.bucket.bucket_name =
            hfdrive_core::storage::BucketName::new("status-failing-scan-b".to_owned()).unwrap();
        let b_root = fixture.directory.path().join("account-b-after-failure");
        std::fs::create_dir(&b_root).unwrap();
        let setup = fixture
            .provider
            .state
            .reserve_setup(hfdrive_state::SetupDraft {
                operation_id: hfdrive_core::ids::OperationId::new(),
                account_key: b_key,
                binding: b_binding,
                initialize: false,
            })
            .await
            .unwrap();
        fixture
            .provider
            .state
            .attach_setup_preview(
                setup.setup_id,
                serde_json::json!({
                    "root_item_id": hfdrive_core::ids::ItemId::new().to_string(),
                    "visibility": "private",
                }),
                b_root.clone(),
                hfdrive_state::ConnectionMode::ReadOnly,
            )
            .await
            .unwrap();
        fixture
            .provider
            .state
            .finalize_setup(setup.setup_id)
            .await
            .unwrap();
        let b_record = fixture
            .provider
            .state
            .reconcile_connections()
            .await
            .unwrap()
            .into_iter()
            .find(|record| record.connection_id == setup.connection_id)
            .unwrap();
        let b_account = wire::AccountStatus {
            state: wire::AuthenticationState::SignedIn,
            profile: Some(wire::AccountProfile {
                account_key: b_key.to_string(),
                issuer: "https://huggingface.co".to_owned(),
                subject: "status-failing-scan-account-b".to_owned(),
                namespace: "fixture-person".to_owned(),
                display_name: "fixture-person".to_owned(),
                avatar_url: None,
                granted_scopes: Some(vec!["openid".to_owned()]),
            }),
            login: None,
            last_error: None,
        };
        // Authentication advances first, but the successful GetStatus waits
        // until the watch publishes the matching B identity and rows.
        let mut b_profile = fixture.provider.current_account().unwrap();
        b_profile.account_key = b_key;
        b_profile.subject = "status-failing-scan-account-b".to_owned();
        fixture.provider.switch_session_for_test(Some(b_profile));
        fixture.provider.publish_account(b_account).await.unwrap();
        fixture
            .provider
            .publish_connection_control(b_record)
            .await
            .unwrap();
        let b_snapshot = fixture.provider.status.borrow().clone();
        assert_eq!(b_snapshot.connections.len(), 1);
        assert_eq!(
            b_snapshot.connections[0].root_path,
            b_root.to_str().unwrap()
        );

        release_tx.send(()).unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
            .await
            .expect("obsolete failing scan finishes")
            .unwrap();
        let ResponseResult::GetStatus(reply) = reply.result.unwrap() else {
            panic!("B status replaces A's failure");
        };
        assert_eq!(reply.event_sequence, b_snapshot.sequence);
        assert_eq!(reply.account, b_snapshot.account);
        assert_eq!(reply.connections, b_snapshot.connections);
        assert!(
            reply
                .connections
                .iter()
                .all(|status| status.root_path != a_root.to_str().unwrap())
        );
        fixture.provider.switch_session_for_test(None);
        fixture.close().await;
    }
}
