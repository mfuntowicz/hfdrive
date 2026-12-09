using System.Collections.ObjectModel;
using System.ComponentModel;
using HfDrive.Protocol;

namespace HfDrive.Desktop.ViewModels;

/// <summary>Why an account cannot be reported as having no unfinished work.</summary>
public enum TrayReadinessFailure
{
    /// <summary>Nothing is wrong as far as this check has observed.</summary>
    None,
    /// <summary>The provider session is not connected or has no accepted status.</summary>
    StatusUnavailable,
    /// <summary>The newest status collection attempt failed, so the last observed status is not provably current.</summary>
    StatusStale,
    /// <summary>The session has been reconnected since the evidence was gathered.</summary>
    SessionChanged,
    /// <summary>No account is signed in.</summary>
    AccountNotSignedIn,
    /// <summary>No connection is configured.</summary>
    NoConnections,
    /// <summary>A connection has no applied remote baseline commit to be reconciled at.</summary>
    MissingBaseline,
    /// <summary>A connection is not in its up-to-date, healthy capability state.</summary>
    NotUpToDate,
    /// <summary>A connection still reports pending, dirty or conflicted files.</summary>
    UnfinishedWork,
    /// <summary>The provider does not advertise the <c>list_activity</c> feature.</summary>
    FeatureUnavailable,
    /// <summary>No <c>list_activity</c> response has been accepted for a connection.</summary>
    ActivityUnknown,
    /// <summary>A <c>list_activity</c> response for a connection is stale.</summary>
    ActivityStale,
    /// <summary>A <c>list_activity</c> request failed for a connection.</summary>
    ActivityFailed,
    /// <summary>An activity record shows unfinished or failed work.</summary>
    WorkRecorded,
}

/// <summary>
/// A bounded <c>list_activity</c> probe: exactly one <c>Limit = 1</c> request.
/// Idle is proven only when the single record slot came back empty and the
/// response carries no continuation cursor, so uninspected pages can never be
/// mistaken for an idle drive. A failed request is recorded as failed, never as
/// idle; a cancelled request leaves no probe at all (unknown, not idle).
/// </summary>
public readonly record struct TrayActivityProbe
{
    /// <summary>An accepted, complete first page, or a recorded request failure.</summary>
    public TrayActivityProbe(Guid connectionId, long sessionGeneration, bool hasItems, bool hasMore, bool failed = false)
    {
        ConnectionId = connectionId;
        SessionGeneration = sessionGeneration;
        HasItems = hasItems;
        HasMore = hasMore;
        Failed = failed;
    }

    /// <summary>A probe whose <c>list_activity</c> request failed.</summary>
    public static TrayActivityProbe FailedProbe(Guid connectionId, long sessionGeneration) =>
        new(connectionId, sessionGeneration, hasItems: false, hasMore: false, failed: true);

    /// <summary>Connection this probe belongs to.</summary>
    public Guid ConnectionId { get; }

    /// <summary>Provider session generation that produced the response.</summary>
    public long SessionGeneration { get; }

    /// <summary>True when the one-record page returned a record.</summary>
    public bool HasItems { get; }

    /// <summary>True when the response carries a continuation cursor.</summary>
    public bool HasMore { get; }

    /// <summary>True when the probe request failed instead of returning a page.</summary>
    public bool Failed { get; }
}

/// <summary>
/// Pure, reusable all-synced readiness evaluation for the tray celebration.
/// Free of WinUI types so the protocol tests can exercise the exact source the
/// tray uses. Readiness requires, for every configured connection, an applied
/// baseline that every observed commit already matches (the provider's
/// <c>baseline_reconciled</c> semantics: an initialized-but-quiet connection
/// with no observed commit is reconciled at its applied commit) plus a healthy
/// up-to-date status with zero pending/dirty/conflict counts and current
/// no-unfinished-work activity evidence. The connection's own
/// <c>PublishedCommit</c> is this device's last publication and is deliberately
/// NOT required to match: a read-only drive or a device fully caught up with
/// another device's commit is up to date without ever publishing itself.
/// </summary>
public static class TraySyncReadiness
{
    /// <summary>Size of the bounded idle probe (one record slot plus a cursor).</summary>
    public const int IdleProbeLimit = 1;

    /// <summary>
    /// The drives one probe pass targets: every configured connection whose
    /// own feed request is not already in flight. The probe lane defers to the
    /// feed's own request for a drive — its response carries fresher evidence
    /// for the display, and a competing probe would supersede (and void) the
    /// user's in-flight continuation — and sends the production probe for the
    /// rest.
    /// </summary>
    public static IEnumerable<Guid> ProbeTargets(IEnumerable<Guid> connectionIds, Func<Guid, bool> feedInFlight)
    {
        foreach (Guid connectionId in connectionIds)
        {
            if (!feedInFlight(connectionId)) yield return connectionId;
        }
    }

    /// <summary>
    /// The production readiness probe request: one record, no cursor — the
    /// bounded probe that decides "idle" for one drive. Every probe path sends
    /// exactly this, never a full page.
    /// </summary>
    public static ListActivityRequest ProbeRequest(Guid connectionId) => new()
    {
        ConnectionId = connectionId,
        Cursor = null,
        Limit = IdleProbeLimit,
    };

    /// <summary>
    /// One account-wide readiness probe pass: every free connection gets
    /// exactly the bounded production probe, and the reply — or the recorded
    /// failure — is written as the drive's evidence here, never by the caller.
    /// A probe whose request failed records an explicit failed probe
    /// (readiness never reuses stale success); a cancelled probe leaves the
    /// drive unknown; a reply for a drive no longer configured is dropped
    /// instead of recorded and the pass continues with the rest — only a
    /// cancelled or retired session ends the pass whole, so a removed drive
    /// never starves the still-configured ones of their evidence.
    /// <paramref name="onSettled"/> runs after each probe so a caller can
    /// surface each drive's outcome as it lands.
    /// </summary>
    public static async Task ProbePassAsync(
        IReadOnlyCollection<Guid> connectionIds,
        Func<Guid, bool> feedInFlight,
        Func<Guid, bool> hasConnection,
        Func<bool> stillSession,
        long generation,
        TraySyncEvidenceBook book,
        Func<Guid, ListActivityRequest, CancellationToken, Task<ListActivityResult>> send,
        CancellationToken cancellationToken,
        Action? onSettled = null)
    {
        foreach (Guid connectionId in ProbeTargets(connectionIds, feedInFlight))
        {
            if (cancellationToken.IsCancellationRequested || !stillSession()) return;
            if (!hasConnection(connectionId)) continue;
            // The recovery epoch and the shared per-drive probe ticket at
            // issuance: a result coming back across a status recovery — or
            // superseded by a newer probe — must never be recorded as current
            // evidence (see TraySyncEvidenceBook).
            long probeEpoch = book.Epoch;
            long probeTicket = book.IssueProbeTicket(connectionId);
            try
            {
                ListActivityResult probePage = await send(connectionId, ProbeRequest(connectionId), cancellationToken).ConfigureAwait(true);
                if (!stillSession()) return;
                if (!hasConnection(connectionId)) continue;
                book.RecordProbe(new TrayActivityProbe(
                    connectionId,
                    generation,
                    hasItems: probePage.Items.Count > 0,
                    hasMore: probePage.NextCursor is not null), probeEpoch, probeTicket);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Cancelled probe: the drive's work state is unknown again, so
                // the previous result must not be reused as current evidence.
                if (stillSession()) book.RemoveProbe(connectionId, probeEpoch, probeTicket);
            }
            catch (Exception)
            {
                if (!stillSession()) return;
                if (!hasConnection(connectionId)) continue;
                // A failed probe invalidates readiness with an explicit failure
                // rather than leaving stale success behind.
                book.RecordProbe(TrayActivityProbe.FailedProbe(connectionId, generation), probeEpoch, probeTicket);
            }
            onSettled?.Invoke();
        }
    }

    /// <summary>
    /// True only when a single accepted <c>list_activity</c> page proves there
    /// is no work at all: the request succeeded, no records were returned and
    /// no continuation cursor points at uninspected pages. The DTO shape alone
    /// is not proof, so this probe carries the observed empty/paging result;
    /// failed and cancelled probes are never idle.
    /// </summary>
    public static bool IsIdleProbe(TrayActivityProbe probe) => !probe.Failed && !probe.HasItems && !probe.HasMore;

    /// <summary>Evaluates overall readiness; the first blocking reason found is reported.</summary>
    public static bool IsAllSynced(IReadOnlyList<ConnectionStatus> connections, TraySyncEvidence evidence) =>
        Evaluate(connections, evidence).Ready;

    /// <summary>
    /// Evaluates readiness and reports the first blocking reason, so the tray
    /// can explain instead of silently not celebrating. Evidence that belongs
    /// to a different session generation or a connection that is no longer
    /// configured is invalid and never reused.
    /// </summary>
    public static TrayReadinessResult Evaluate(IReadOnlyList<ConnectionStatus> connections, TraySyncEvidence evidence)
    {
        if (evidence is null)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.StatusUnavailable, Guid.Empty);
        }

        if (!evidence.HasAcceptedStatus)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.StatusUnavailable, Guid.Empty);
        }

        if (!evidence.StatusEvidenceAvailable)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.StatusStale, Guid.Empty);
        }

        if (!evidence.SessionMatches)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.SessionChanged, Guid.Empty);
        }

        if (evidence.AccountState != AuthenticationState.SignedIn)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.AccountNotSignedIn, Guid.Empty);
        }

        if (connections is null || connections.Count == 0)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.NoConnections, Guid.Empty);
        }

        foreach (ConnectionStatus connection in connections)
        {
            TrayReadinessResult blocked = EvaluateConnection(connection);
            if (!blocked.Ready)
            {
                return blocked;
            }
        }

        if (!evidence.ActivityFeatureAvailable)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.FeatureUnavailable, Guid.Empty);
        }

        foreach (ConnectionStatus connection in connections)
        {
            TrayReadinessResult blocked = EvaluateActivity(connection.ConnectionId, evidence);
            if (!blocked.Ready)
            {
                return blocked;
            }
        }

        return new TrayReadinessResult(true, TrayReadinessFailure.None, Guid.Empty);
    }

    /// <summary>
    /// Status-level readiness for one connection: an applied baseline that any
    /// observed commit already matches (an initialized-but-quiet connection
    /// with no observed commit is reconciled at its applied commit), plus the
    /// authoritative up-to-date capability/health state and zero
    /// pending/dirty/conflict counts. <c>PublishedCommit</c> is not part of
    /// this check by design.
    /// </summary>
    public static TrayReadinessResult EvaluateConnection(ConnectionStatus connection)
    {
        if (connection.AppliedCommit is not { } applied)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.MissingBaseline, connection.ConnectionId);
        }

        if (connection.ObservedCommit is { } observed && observed != applied)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.NotUpToDate, connection.ConnectionId);
        }

        if (connection.State != ConnectionState.UpToDate)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.NotUpToDate, connection.ConnectionId);
        }

        if (connection.Capability is not (CapabilityState.Writable or CapabilityState.ReadOnly))
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.NotUpToDate, connection.ConnectionId);
        }

        if (connection.LastError is not null)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.NotUpToDate, connection.ConnectionId);
        }

        if (connection.PendingFiles != 0 || connection.DirtyFiles != 0 || connection.ConflictFiles != 0)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.UnfinishedWork, connection.ConnectionId);
        }

        return new TrayReadinessResult(true, TrayReadinessFailure.None, connection.ConnectionId);
    }

    /// <summary>
    /// Current no-unfinished-work evidence for one configured connection.
    /// Only a fresh, current-generation, accepted idle probe counts; failure,
    /// staleness, a missing probe, active/failed work or uninspected pages all
    /// block readiness. Callers evaluate every configured connection.
    /// </summary>
    public static TrayReadinessResult EvaluateActivity(Guid connectionId, TraySyncEvidence evidence)
    {
        if (!evidence.ActivityFeatureAvailable)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.FeatureUnavailable, connectionId);
        }

        if (!evidence.TryGetActivityEvidence(connectionId, out TrayActivityProbe probe))
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.ActivityUnknown, connectionId);
        }

        if (!evidence.SessionMatches || probe.SessionGeneration != evidence.SessionGeneration)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.ActivityStale, connectionId);
        }

        if (probe.Failed)
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.ActivityFailed, connectionId);
        }

        if (!IsIdleProbe(probe))
        {
            return new TrayReadinessResult(false, TrayReadinessFailure.WorkRecorded, connectionId);
        }

        return new TrayReadinessResult(true, TrayReadinessFailure.None, connectionId);
    }
}

/// <summary>Readiness verdict: ready plus the first blocking reason and its connection.</summary>
public readonly record struct TrayReadinessResult(bool Ready, TrayReadinessFailure Failure, Guid ConnectionId);

/// <summary>
/// Small, boring evidence bag for the readiness evaluation: the account and
/// session state plus one <c>list_activity</c> outcome per connection. Status
/// records themselves are carried by the caller's connection list. Evidence
/// with a different session generation or an unknown connection id is never
/// consulted, so a stale or foreign success cannot celebrate.
/// </summary>
public sealed class TraySyncEvidence
{
    private readonly Dictionary<Guid, TrayActivityProbe> _probes = new();

    /// <summary>True once the live session has accepted a status snapshot.</summary>
    public required bool HasAcceptedStatus { get; init; }

    /// <summary>
    /// True while the newest status collection attempt succeeded: a failed
    /// <c>get_status</c> leaves the last observed rows visible but no longer
    /// provably current, so no celebration may ride on them.
    /// </summary>
    public required bool StatusEvidenceAvailable { get; init; }

    /// <summary>Account state from the accepted status.</summary>
    public required AuthenticationState AccountState { get; init; }

    /// <summary>Live provider session generation the status belongs to.</summary>
    public required long SessionGeneration { get; init; }

    /// <summary>False when this session generation differs from the live one.</summary>
    public required bool SessionMatches { get; init; }

    /// <summary>True when the provider advertises the <c>list_activity</c> feature.</summary>
    public required bool ActivityFeatureAvailable { get; init; }

    /// <summary>Records one accepted bounded probe (replacing any earlier evidence).</summary>
    public void SetActivityProbe(TrayActivityProbe probe) => _probes[probe.ConnectionId] = probe;

    /// <summary>Gets the recorded probe; false means unknown, never idle.</summary>
    public bool TryGetActivityEvidence(Guid connectionId, out TrayActivityProbe probe) =>
        _probes.TryGetValue(connectionId, out probe);
}

/// <summary>
/// Persistent readiness-evidence book for one tray session: the bounded
/// <c>list_activity</c> probes plus the freshness of the status evidence. It is
/// the single place where the recovery rule lives: while the newest status
/// collection attempt failed, the last observed rows stay on screen but nothing
/// may celebrate on them, and once fresh status evidence arrives again, every
/// probe observed before that recovery is discarded — the celebration must
/// never animate from idle probes predating the status change the recovery
/// revealed. Pure (no WinUI types) so the protocol tests drive the exact rule
/// the tray ships.
/// </summary>
public sealed class TraySyncEvidenceBook
{
    private readonly Dictionary<Guid, TrayActivityProbe> _probes = new();
    private readonly Dictionary<Guid, long> _probeIssued = new();
    private readonly Dictionary<Guid, long> _probeAccepted = new();
    private long _epoch;

    /// <summary>
    /// True while the newest status collection attempt succeeded. Starts false
    /// and turns true only on applied status evidence.
    /// </summary>
    public bool StatusEvidenceAvailable { get; private set; }

    /// <summary>
    /// Recovery epoch, captured when a probe request is issued. Clearing the
    /// probe dictionary cannot invalidate a request already in flight, so
    /// every result is stamped with the epoch it was issued under and rejected
    /// when it comes back across a recovery.
    /// </summary>
    public long Epoch => _epoch;

    /// <summary>
    /// Records applied status evidence (a fresh <c>get_status</c> snapshot or a
    /// newer live event). Restoring evidence after an outage starts a new
    /// recovery epoch and discards every probe observed before the recovery:
    /// the celebration must never animate from idle probes predating the
    /// status change the recovery revealed.
    /// </summary>
    public void RecordStatusApplied()
    {
        if (!StatusEvidenceAvailable)
        {
            _probes.Clear();
            _epoch++;
        }
        StatusEvidenceAvailable = true;
    }

    /// <summary>
    /// Records a failed status collection attempt: the last observed status is
    /// no longer provably current and must not celebrate until fresh status
    /// evidence is applied.
    /// </summary>
    public void RecordStatusCollectionFailed() => StatusEvidenceAvailable = false;

    private long _walks;
    private long _settledWalk;

    /// <summary>Opens one status walk and returns its issuance ticket.</summary>
    public long BeginStatusWalk() => ++_walks;

    /// <summary>
    /// Records applied status evidence for one walk. Only the newest walk to
    /// settle may change freshness: an older walk's late reply can neither
    /// restore the evidence a newer walk withdrew nor undo what a newer one
    /// confirmed — its rows still apply through the sequence checks. Returns
    /// whether this walk's settlement landed: a collection reporting success
    /// must know its reply confirmed the rows while a newer walk still owns
    /// the freshness.
    /// </summary>
    public bool RecordWalkApplied(long ticket)
    {
        if (ticket < _settledWalk) return false;
        _settledWalk = ticket;
        RecordStatusApplied();
        return true;
    }

    /// <summary>Records a failed collection for one walk, under the same
    /// ordering rule as <see cref="RecordWalkApplied"/>.</summary>
    public bool RecordWalkFailed(long ticket)
    {
        if (ticket < _settledWalk) return false;
        _settledWalk = ticket;
        RecordStatusCollectionFailed();
        return true;
    }

    /// <summary>The provider session generation changed: no evidence survives it.</summary>
    public void SessionChanged()
    {
        _probes.Clear();
        _probeIssued.Clear();
        _probeAccepted.Clear();
        _epoch++;
        StatusEvidenceAvailable = false;
    }

    /// <summary>Discards every probe (unknown is never idle); status evidence is untouched.</summary>
    public void ClearProbes() => _probes.Clear();

    /// <summary>
    /// Issues the shared per-drive probe ticket, captured at request issuance.
    /// The selection reload's first-page probe and the bounded poll probe share
    /// one sequence per drive, so results are accepted in observation order and
    /// an older empty page can never overwrite newer work evidence.
    /// </summary>
    public long IssueProbeTicket(Guid connectionId) =>
        _probeIssued[connectionId] = _probeIssued.GetValueOrDefault(connectionId) + 1;

    /// <summary>
    /// Records one probe result, stamped with the recovery epoch and the
    /// per-drive ticket captured at issuance. False means it is rejected as
    /// superseded: issued before the last recovery (an old empty page must
    /// never look idle after the status changed) or older than the result
    /// already accepted for this drive.
    /// </summary>
    public bool RecordProbe(TrayActivityProbe probe, long epoch, long ticket)
    {
        if (epoch != _epoch) return false;
        if (ticket < _probeAccepted.GetValueOrDefault(probe.ConnectionId)) return false;
        _probeAccepted[probe.ConnectionId] = ticket;
        _probes[probe.ConnectionId] = probe;
        return true;
    }

    /// <summary>
    /// Discards one connection's probe (a cancelled request leaves unknown,
    /// never idle); false means the request is superseded — predating the last
    /// recovery or older than the accepted result — and may not erase newer
    /// evidence.
    /// </summary>
    public bool RemoveProbe(Guid connectionId, long epoch, long ticket)
    {
        if (epoch != _epoch) return false;
        if (ticket < _probeAccepted.GetValueOrDefault(connectionId)) return false;
        _probeAccepted[connectionId] = ticket;
        return _probes.Remove(connectionId);
    }

    /// <summary>
    /// True when a newer probe result for the drive has already been accepted:
    /// the page this ticket belongs to is older evidence — its rows must not
    /// repaint the display and its result was (or will be) rejected.
    /// </summary>
    public bool IsSupersededEvidence(Guid connectionId, long ticket) =>
        ticket < _probeAccepted.GetValueOrDefault(connectionId);

    /// <summary>
    /// Records the evidence of an observed continuation page against the
    /// shared per-drive ticket: a nonempty page is positive work evidence. An
    /// empty page never proves idle — it may sit behind earlier pages — and an
    /// empty page that still carries a continuation is recorded as nonterminal
    /// evidence: uninspected pages exist, so the older idle proof must retire
    /// instead of staying eligible for the celebration. Only a terminal empty
    /// continuation says nothing at all and is discarded. Superseded tickets
    /// are rejected like every other result.
    /// </summary>
    public bool RecordContinuationEvidence(Guid connectionId, long generation, long epoch, long ticket, int itemCount, bool hasMore)
    {
        if (itemCount == 0 && !hasMore) return false;
        return RecordProbe(new TrayActivityProbe(connectionId, generation, hasItems: itemCount > 0, hasMore: hasMore), epoch, ticket);
    }

    /// <summary>Builds the evaluation snapshot of the book's current evidence.</summary>
    public TraySyncEvidence Snapshot(
        bool hasAcceptedStatus,
        AuthenticationState accountState,
        long sessionGeneration,
        bool sessionMatches,
        bool activityFeatureAvailable)
    {
        var evidence = new TraySyncEvidence
        {
            HasAcceptedStatus = hasAcceptedStatus,
            StatusEvidenceAvailable = StatusEvidenceAvailable,
            AccountState = accountState,
            SessionGeneration = sessionGeneration,
            SessionMatches = sessionMatches,
            ActivityFeatureAvailable = activityFeatureAvailable,
        };
        foreach (TrayActivityProbe probe in _probes.Values)
        {
            evidence.SetActivityProbe(probe);
        }
        return evidence;
    }
}

/// <summary>
/// Pure progress wording for one activity row, free of WinUI types so the
/// protocol tests exercise the exact source the tray ships.
///
/// The two quantities are never conflated: the durable figure
/// (<see cref="ActivityRecord.BytesCompleted"/>) is real delivered bytes or
/// durable upload bytes and is the only "uploaded" number, while the live send
/// estimate (<see cref="ActivityRecord.SendProgressBytes"/>) is forward
/// progress only — it counts payload bytes the transport processed (including
/// content-addressed chunks never transmitted) and can reach the total while
/// nothing is durable. It is therefore labeled "processed", never presented as
/// uploaded bytes. An estimate that does not exceed the durable figure
/// (omitted, zero or lagging) never changes the durable wording.
/// </summary>
public static class TrayActivityProgress
{
    public static string Text(ulong durableBytes, ulong? totalBytes, ulong? sendProgressBytes, Func<ulong, string> formatBytes)
    {
        string durable = formatBytes(durableBytes);
        string? processed = sendProgressBytes is { } sending && sending > durableBytes
            ? formatBytes(sending)
            : null;
        if (totalBytes is not { } total)
        {
            return processed is null
                ? $"{durable} · total size unknown"
                : $"{processed} processed · {durable} uploaded · total size unknown";
        }
        string formattedTotal = formatBytes(total);
        return processed is null
            ? $"{durable} of {formattedTotal}"
            : $"{processed} of {formattedTotal} processed · {durable} uploaded";
    }
}

/// <summary>
/// One connection row for the tray panel. The row instance is bound 1:1 to a
/// connection id for as long as that connection is configured: a fresher
/// observed record updates the row in place (raising change notifications for
/// the derived texts) instead of replacing the instance, so the selector's
/// chosen item survives status revisions and the paged activity/history behind
/// it are never reloaded.
/// </summary>
public sealed class TrayConnectionRow : INotifyPropertyChanged
{
    private ConnectionStatus _status;

    public TrayConnectionRow(ConnectionStatus status) => _status = status;

    public event PropertyChangedEventHandler? PropertyChanged;

    public ConnectionStatus Status => _status;

    public string TitleDisplay => TrayIssueProjection.ConnectionTitle(_status);

    public string DetailText => _status.Mode == ConnectionMode.ReadOnly
        ? "Read-only — local changes cannot be uploaded."
        : $"{_status.PendingFiles} pending · {_status.DirtyFiles} local changes · {_status.ConflictFiles} conflicts";

    public string RootPath => _status.RootPath;

    /// <summary>
    /// Informational note for the row — the pending-discovery wording (via the
    /// exact label rule) and/or the unmeasured-counter caveat — or null. Bound
    /// by the connection selector so the note is visible where the title is
    /// shown; derived independently of any issue-card suppression.
    /// </summary>
    public string? NoteText
    {
        get
        {
            string? label = TrayIssueProjection.IsPendingDiscoveryState(_status)
                ? StatusDisplayText.Get(_status)
                : null;
            string? note = TrayIssueProjection.IsInformationalEvidence(_status)
                ? TrayIssueProjection.DisplayEvidence(_status.LastError!.Message)
                : null;
            return (label, note) switch
            {
                (null, null) => null,
                ({ } found, null) => found,
                (null, { } caveat) => caveat,
                ({ } found, { } caveat) => $"{found} — {caveat}",
            };
        }
    }

    /// <summary>
    /// The recorded error for the row, or null. The standalone unstarted-
    /// inventory diagnostic is unknown evidence and never a critical
    /// "Provider error Busy"; an unmeasured-counter caveat stays visible as a
    /// plain informational note; every genuine error keeps its framing with
    /// the discovery clause stripped.
    /// </summary>
    public string? ErrorText
    {
        get
        {
            if (_status.LastError is not { } error || TrayIssueProjection.IsPendingDiscoveryEvidence(_status))
                return null;
            string text = TrayIssueProjection.DisplayEvidence(error.Message);
            return TrayIssueProjection.IsInformationalEvidence(_status)
                ? text
                : $"Provider error {error.Code}: {text}";
        }
    }

    /// <summary>
    /// Applies a fresher observed record in place; an equal record churns
    /// nothing. Bindings follow through change notifications, never through an
    /// instance swap that would clear the selected item.
    /// </summary>
    public void Update(ConnectionStatus status)
    {
        if (Equals(_status, status)) return;
        _status = status;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Status)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(TitleDisplay)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(DetailText)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(RootPath)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(ErrorText)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(NoteText)));
    }
}

/// <summary>
/// Pure in-place reconciliation of the tray's connection rows with freshly
/// observed records (already in display order). Row instances follow connection
/// ids: a changed record updates its row in place, an unchanged record touches
/// nothing, and only a genuinely added or removed connection edits the
/// collection. Nothing ever clears it, so the selected item and the paged
/// activity/history behind it survive every status application.
/// </summary>
public static class TrayConnectionRows
{
    public static void Reconcile(ObservableCollection<TrayConnectionRow> rows, IReadOnlyList<ConnectionStatus> orderedRecords)
    {
        var target = new List<TrayConnectionRow>(orderedRecords.Count);
        var existingById = new Dictionary<Guid, TrayConnectionRow>(rows.Count);
        foreach (TrayConnectionRow row in rows)
        {
            existingById.TryAdd(row.Status.ConnectionId, row);
        }
        foreach (ConnectionStatus record in orderedRecords)
        {
            if (existingById.Remove(record.ConnectionId, out TrayConnectionRow? existing))
            {
                existing.Update(record);
                target.Add(existing);
            }
            else
            {
                target.Add(new TrayConnectionRow(record));
            }
        }

        for (int index = rows.Count - 1; index >= 0; index--)
        {
            if (!existingById.ContainsKey(rows[index].Status.ConnectionId)) continue;
            rows.RemoveAt(index);
        }
        for (int index = 0; index < target.Count; index++)
        {
            if (index < rows.Count && rows[index].Status.ConnectionId == target[index].Status.ConnectionId) continue;
            int moved = -1;
            for (int scan = index; scan < rows.Count; scan++)
            {
                if (rows[scan].Status.ConnectionId == target[index].Status.ConnectionId)
                {
                    moved = scan;
                    break;
                }
            }
            if (moved >= 0)
            {
                rows.Move(moved, index);
            }
            else
            {
                rows.Insert(index, target[index]);
            }
        }
    }
}

/// <summary>Which shape of <c>list_activity</c> request is being issued.</summary>
public enum TrayActivityRequest
{
    /// <summary>The poll's first-page refresh of the displayed list.</summary>
    PollRefresh,
    /// <summary>A full reload of the feed (selection change or explicit refresh).</summary>
    Reload,
    /// <summary>The user's Show-more continuation past the loaded pages.</summary>
    Continuation,
}

/// <summary>
/// Pure paging and request bookkeeping for the tray's activity feed, free of
/// WinUI types so the protocol tests drive the exact source the tray uses.
///
/// Rows wrap immutable records: a refreshed first page replaces the rows whose
/// records it reobserved (that is how byte progress advances on screen) while
/// rows loaded from deeper pages survive untouched and no activity id is shown
/// twice. But a first page without a continuation cursor is the complete
/// current listing — in particular an empty terminal first page proves the feed
/// is now empty — so it replaces every row and resets the cursor and paging
/// flag: completed files never accumulate as if they were still active.
///
/// Requests are scoped to the feed they belong to (the selected connection and
/// session generation): a polling refresh never begins while a request for the
/// same feed — in particular the user's continuation — is in flight, because it
/// would supersede that request's stamp and silently drop its response, while
/// another drive's in-flight request never blocks this feed's Show more. A
/// full reload supersedes an in-flight request by design (the user asked for a
/// complete replacement) and the request stamps drop the superseded late
/// response.
///
/// Retention is a bounded window: rows loaded from user pages and refreshed
/// head pages together never exceed <see cref="MaxRetainedRows"/> between
/// polls, dropping the oldest tail rows, so a long sync can never accumulate an
/// unbounded list of completed files. A dropped row is forgotten entirely and
/// may reappear if a later page reobserves it.
/// </summary>
public sealed class TrayActivityFeed
{
    /// <summary>Bound on the rows retained between polls (user pages plus the refreshed head).</summary>
    public const int MaxRetainedRows = 200;

    private readonly HashSet<Guid> _seen = new();
    private readonly HashSet<Guid> _lastHead = new();
    private readonly List<Guid> _lastHeadOrder = new();
    private bool _lastHeadTerminal;
    private string? _lastHeadCursor;

    /// <summary>
    /// True while the cursor follows the head's own continuation — a rebase
    /// hands it over and it stays head-owned through every following head
    /// until a continuation actually lands. Tracked separately from the
    /// retained rows: the rows keep their paging state while the cursor
    /// follows the listing.
    /// </summary>
    private bool _cursorFromHead = true;
    private readonly List<Guid> _retention = new();

    /// <summary>
    /// The retained rows still awaiting reobservation by the traversal of the
    /// current base. A row reobserved on the way leaves the set; when the
    /// traversal reaches its end, a row still listed here was never
    /// reobserved and is obsolete. Only retained rows are tracked, so the
    /// metadata is bounded by the row window and shrinks with pruning and
    /// eviction.
    /// </summary>
    private HashSet<Guid>? _rebaseTraversal;

    /// <summary>True while the traversal follows heads — no continuation has
    /// landed since the base — so a head that replaces the previous one
    /// replaces the base and restarts the traversal with it.</summary>
    private bool _traversalHeadPhase;

    /// <summary>
    /// How many retained rows the open traversal still awaits reobservation —
    /// the traversal metadata is bounded by the row window and shrinks with
    /// pruning and eviction (see <see cref="OpenTraversal{T}"/>).
    /// </summary>
    public int AwaitingReobservation => _rebaseTraversal?.Count ?? 0;

    private readonly Dictionary<(Guid ConnectionId, long Generation), long> _ticket = new();
    private long _nextTicket;

    /// <summary>Cursor past every loaded page; null when nothing more can load.</summary>
    public string? Cursor { get; private set; }

    /// <summary>True once the user paged past the first page.</summary>
    public bool PagedBeyondFirst { get; private set; }

    /// <summary>True when the loaded pages end at a continuation cursor.</summary>
    public bool HasMore => Cursor is not null;

    /// <summary>True while a live request for this feed awaits its response.</summary>
    public bool IsInFlight(Guid connectionId, long generation) => _ticket.ContainsKey((connectionId, generation));

    /// <summary>Forgets the paging state (a fresh selection starts from its first page).</summary>
    public void Reset()
    {
        _seen.Clear();
        _lastHead.Clear();
        _lastHeadTerminal = false;
        _lastHeadCursor = null;
        _retention.Clear();
        _rebaseTraversal = null;
        _traversalHeadPhase = false;
        Cursor = null;
        PagedBeyondFirst = false;
        _cursorFromHead = true;
    }

    /// <summary>
    /// Begins one request for its feed and returns its ticket, or null when a
    /// live request for the same (connection, generation) owns the feed and
    /// this one must be deferred instead of racing it (see the class doc). A
    /// full reload supersedes the in-flight ticket by design: the superseded
    /// request neither blocks new requests nor releases the newer ticket when
    /// its late response finally lands.
    /// </summary>
    public long? TryBegin(TrayActivityRequest request, Guid connectionId, long generation)
    {
        var key = (connectionId, generation);
        if (request != TrayActivityRequest.Reload && _ticket.ContainsKey(key)) return null;
        long ticket = ++_nextTicket;
        _ticket[key] = ticket;
        return ticket;
    }

    /// <summary>
    /// Ends one request; a superseded ticket's late end is a no-op. The result
    /// reports whether this end released the feed's current ticket — only that
    /// release may dispatch a waiting refill, never the late end of a request
    /// a newer one already replaced.
    /// </summary>
    public bool End(Guid connectionId, long generation, long ticket)
    {
        var key = (connectionId, generation);
        if (_ticket.TryGetValue(key, out long current) && current == ticket)
        {
            _ticket.Remove(key);
            return true;
        }
        return false;
    }

    /// <summary>
    /// Applies one observed first page. A terminal page (no continuation
    /// cursor) is the complete listing and replaces every row. A terminal-free
    /// page either replaces the list (nothing deeper is loaded) or refreshes
    /// the head in place: a reobserved record whose values changed gets a
    /// replacement row built by <paramref name="createRow"/> (an unchanged
    /// record keeps its row instance, so nothing churns), and every row the
    /// page did not reobserve — the tail the user loaded — keeps its instance
    /// and its relative order after the head. A live tail cursor still points
    /// past more pages than the head's and is kept; an exhausted feed that
    /// grows again rebases its continuation on the fresh cursor so Show more
    /// resumes (re-fetched overlap is deduplicated).
    /// </summary>
    public void ApplyFirstPage<T>(
        IList<T> rows,
        Func<T, ActivityRecord> recordOf,
        Func<ActivityRecord, T> createRow,
        IReadOnlyList<ActivityRecord> firstPage,
        string? nextCursor,
        bool replace)
    {
        // Growth is a record neither retained nor seen in the previous head:
        // evicting the original head at the retention bound is not growth, so
        // a stable listing never reopens the cursor on every poll. Overlap is
        // judged against the retained rows and the last observed head alike —
        // an ordinary growth page over a partly-evicted head is continuity,
        // not a discontinuity. A head observed after a terminal head is direct
        // evidence of another page even without a new record: the listing
        // grew beyond the completeness the old head claimed. An exhaustion
        // the user reached by paging stays exhausted until such evidence.
        bool previousHeadTerminal = _lastHeadTerminal;
        bool previousHeadNonempty = _lastHead.Count > 0;
        string? previousHeadCursor = _lastHeadCursor;
        bool grew = firstPage.Any(record => !_seen.Contains(record.ActivityId) && !_lastHead.Contains(record.ActivityId));
        bool overlaps = firstPage.Any(record => _seen.Contains(record.ActivityId) || _lastHead.Contains(record.ActivityId));
        // The head itself moved: its boundary (the id set) or its continuation
        // differs from the previous one. When the old head's rows disappear
        // the former tail becomes the new head — every id already seen in an
        // older page — and an exhausted feed must reopen onto the head's
        // continuation or the new records behind it are unreachable. An
        // actually unchanged head keeps an exhaustion the user reached by
        // paging closed.
        bool headChanged = previousHeadCursor != nextCursor
            || previousHeadNonempty != (firstPage.Count > 0)
            || firstPage.Count != _lastHead.Count
            || firstPage.Any(record => !_lastHead.Contains(record.ActivityId));
        // A forward slide — the head window moved down past the previous
        // head's first id, dropped an earlier member while a later one is
        // retained (an interior deletion), or dropped a member while
        // extending past its end — is a moved listing, not growth prepended
        // to or appended onto an intact head: its own continuation addresses
        // the unseen records behind it, so the cursor follows it instead of
        // starting past the loaded tail and skipping them. A prepend that
        // only truncates the old head's suffix at the row bound, and growth
        // onto an intact head, keep the tail cursor.
        int lastRetainedIndex = -1;
        for (int index = 0; index < _lastHeadOrder.Count; index++)
        {
            Guid previousId = _lastHeadOrder[index];
            if (firstPage.Any(record => record.ActivityId == previousId)) lastRetainedIndex = index;
        }
        bool interiorDeletion = false;
        for (int index = 0; index < lastRetainedIndex; index++)
        {
            if (!firstPage.Any(record => record.ActivityId == _lastHeadOrder[index]))
            {
                interiorDeletion = true;
                break;
            }
        }
        bool headSlid = firstPage.Count > 0
            && previousHeadNonempty
            && (interiorDeletion
                || (!_lastHead.Contains(firstPage[^1].ActivityId)
                    && _lastHead.Any(id => !firstPage.Any(record => record.ActivityId == id))));
        _lastHead.Clear();
        _lastHeadOrder.Clear();
        foreach (ActivityRecord record in firstPage)
        {
            _lastHead.Add(record.ActivityId);
            _lastHeadOrder.Add(record.ActivityId);
        }
        _lastHeadTerminal = nextCursor is null;
        _lastHeadCursor = nextCursor;

        if (nextCursor is null)
        {
            RebuildFromScratch(rows, createRow, firstPage);
            Cursor = null;
            PagedBeyondFirst = false;
            _cursorFromHead = true;
            _rebaseTraversal = null;
            FinalizeRows(rows, recordOf);
            return;
        }
        if (replace)
        {
            RebuildFromScratch(rows, createRow, firstPage);
            Cursor = nextCursor;
            PagedBeyondFirst = false;
            _cursorFromHead = true;
            OpenTraversal(rows, recordOf, firstPage);
            FinalizeRows(rows, recordOf);
            return;
        }

        ReconcileHead(rows, recordOf, createRow, firstPage);
        Touch(firstPage);
        if (!overlaps && grew && Cursor is not null)
        {
            // The fresh head shares nothing with the loaded window and the
            // live tail cursor points past that window: keeping it would skip
            // every intervening record. The display restarts from the fresh
            // head and pages from its continuation to close the gap toward the
            // older content (already-shown rows dedupe on the way down). An
            // exhausted feed has no such gap — its rebase already pages the
            // whole distance.
            RebuildFromScratch(rows, createRow, firstPage);
            Cursor = nextCursor;
            PagedBeyondFirst = false;
            OpenTraversal(rows, recordOf, firstPage);
            FinalizeRows(rows, recordOf);
            return;
        }
        // A previously nonempty head turning into an empty nonterminal one —
        // or an empty head moving to a different continuation — is a changed
        // listing whose continuation addresses unseen records: the cursor
        // rebases onto it whether the old tail was live or exhausted (keeping
        // the old cursor would skip those records), exactly once per observed
        // transition. An exhausted feed otherwise rebases on evidence of
        // growth — or when the previous head claimed completeness and the
        // fresh head again carries a continuation. An exhaustion the user
        // reached by paging, with an unchanged listing, stays exhausted. Once
        // rebased onto a head, the cursor stays head-owned until a
        // continuation actually lands: every following head's own continuation
        // is adopted instead of a stale one.
        bool emptyHeadChanged = firstPage.Count == 0
            && (previousHeadNonempty || previousHeadCursor != nextCursor);
        if (_cursorFromHead
            || emptyHeadChanged
            || headSlid
            || (Cursor is null && (grew || previousHeadTerminal || headChanged)))
        {
            // Adopting the head's own continuation from a tail-owned (or
            // exhausted) cursor is a rebase: the retained rows are at risk
            // until the traversal from this head reaches its end. While the
            // cursor still follows heads — no continuation has landed yet — a
            // head that replaces the previous one replaces the base too, so
            // the traversal restarts with it; the replaced head's rows are
            // obsolete just like the ones it slid past. After a continuation
            // lands, further observations extend the open traversal.
            if (!_cursorFromHead || _rebaseTraversal is null || _traversalHeadPhase) OpenTraversal(rows, recordOf, firstPage);
            else ObserveTraversal(firstPage);
            Cursor = nextCursor;
            _cursorFromHead = true;
        }
        else
        {
            ObserveTraversal(firstPage);
        }
        FinalizeRows(rows, recordOf);
    }

    /// <summary>
    /// Applies one observed continuation page: unseen records append after the
    /// loaded rows and the cursor advances past this page (or ends the feed
    /// when the page is terminal). A reobserved retained row carrying newer
    /// bytes or a failure updates its row in place — never silently keeps the
    /// stale copy and never duplicates it.
    /// </summary>
    public void ApplyContinuationPage<T>(
        IList<T> rows,
        Func<T, ActivityRecord> recordOf,
        Func<ActivityRecord, T> createRow,
        IReadOnlyList<ActivityRecord> page,
        string? nextCursor)
    {
        foreach (ActivityRecord record in page)
        {
            if (_seen.Add(record.ActivityId))
            {
                rows.Add(createRow(record));
            }
            else
            {
                RefreshRetained(rows, recordOf, createRow, record);
            }
        }
        Cursor = nextCursor;
        PagedBeyondFirst = true;
        _cursorFromHead = false;
        if (_rebaseTraversal is { } atRisk)
        {
            // Rows the page reobserved are current; the rest stay at risk
            // until the traversal ends.
            _traversalHeadPhase = false;
            foreach (ActivityRecord record in page) atRisk.Remove(record.ActivityId);
            if (nextCursor is null)
            {
                // The rebased traversal reached its end: the fresh head plus
                // the pages down to here are the complete current listing, so
                // a row still awaiting reobservation is gone — obsolete rows
                // (and the transfers they still count) may not outlive the
                // traversal that replaced them.
                _rebaseTraversal = null;
                for (int index = rows.Count - 1; index >= 0; index--)
                {
                    Guid activityId = recordOf(rows[index]).ActivityId;
                    if (!atRisk.Contains(activityId)) continue;
                    rows.RemoveAt(index);
                    RemoveRetention(activityId);
                }
            }
        }
        Touch(page);
        FinalizeRows(rows, recordOf);
    }

    /// <summary>
    /// Starts the traversal of a fresh base: the retained rows it never
    /// reobserves before its end are obsolete once it reaches that end. Only
    /// retained rows are tracked — the metadata is bounded by the row window —
    /// and each reobservation retires its entry.
    /// </summary>
    private void OpenTraversal<T>(IList<T> rows, Func<T, ActivityRecord> recordOf, IReadOnlyList<ActivityRecord> firstPage)
    {
        _rebaseTraversal = new HashSet<Guid>();
        _traversalHeadPhase = true;
        foreach (T row in rows)
        {
            Guid activityId = recordOf(row).ActivityId;
            if (!firstPage.Any(record => record.ActivityId == activityId)) _rebaseTraversal.Add(activityId);
        }
    }

    private void ObserveTraversal(IReadOnlyList<ActivityRecord> page)
    {
        if (_rebaseTraversal is not { } atRisk) return;
        foreach (ActivityRecord record in page) atRisk.Remove(record.ActivityId);
    }

    private void RemoveRetention(Guid activityId)
    {
        for (int index = 0; index < _retention.Count; index++)
        {
            if (_retention[index] != activityId) continue;
            _retention.RemoveAt(index);
            return;
        }
    }

    private void RebuildFromScratch<T>(IList<T> rows, Func<ActivityRecord, T> createRow, IReadOnlyList<ActivityRecord> page)
    {
        rows.Clear();
        _retention.Clear();
        var seen = new HashSet<Guid>();
        foreach (ActivityRecord record in page)
        {
            if (seen.Add(record.ActivityId))
            {
                rows.Add(createRow(record));
                _retention.Add(record.ActivityId);
            }
        }
    }

    /// <summary>Records the page's records as the most recently observed rows.</summary>
    private void Touch(IReadOnlyList<ActivityRecord> page)
    {
        foreach (ActivityRecord record in page)
        {
            _retention.Remove(record.ActivityId);
            _retention.Add(record.ActivityId);
        }
    }

    /// <summary>
    /// Updates a retained row with a fresher record at its own position (the
    /// rows are immutable, so a changed record gets a replacement row and an
    /// unchanged one keeps its instance).
    /// </summary>
    private static void RefreshRetained<T>(
        IList<T> rows,
        Func<T, ActivityRecord> recordOf,
        Func<ActivityRecord, T> createRow,
        ActivityRecord record)
    {
        for (int index = 0; index < rows.Count; index++)
        {
            if (recordOf(rows[index]).ActivityId != record.ActivityId) continue;
            if (recordOf(rows[index]) != record)
                rows[index] = createRow(record);
            return;
        }
    }

    /// <summary>
    /// Bounds retention as a window over observation order: the least recently
    /// observed rows fall out first, so the page the user just requested is
    /// always included. A dropped row is forgotten entirely and may reappear
    /// when a later page reobserves it.
    /// </summary>
    private void FinalizeRows<T>(IList<T> rows, Func<T, ActivityRecord> recordOf)
    {
        while (rows.Count > MaxRetainedRows)
        {
            if (_retention.Count == 0)
            {
                Guid droppedTail = recordOf(rows[^1]).ActivityId;
                rows.RemoveAt(rows.Count - 1);
                _rebaseTraversal?.Remove(droppedTail);
                continue;
            }
            Guid dropped = _retention[0];
            _retention.RemoveAt(0);
            for (int index = 0; index < rows.Count; index++)
            {
                if (recordOf(rows[index]).ActivityId != dropped) continue;
                rows.RemoveAt(index);
                _rebaseTraversal?.Remove(dropped);
                break;
            }
        }
        _seen.Clear();
        foreach (T row in rows)
        {
            _seen.Add(recordOf(row).ActivityId);
        }
    }

    private static void ReconcileHead<T>(
        IList<T> rows,
        Func<T, ActivityRecord> recordOf,
        Func<ActivityRecord, T> createRow,
        IReadOnlyList<ActivityRecord> firstPage)
    {
        var known = new Dictionary<Guid, (T Row, ActivityRecord Record)>(rows.Count);
        foreach (T row in rows)
        {
            ActivityRecord record = recordOf(row);
            if (!known.ContainsKey(record.ActivityId))
                known[record.ActivityId] = (row, record);
        }

        var displayed = new HashSet<Guid>(rows.Count);
        var next = new List<T>(rows.Count + firstPage.Count);
        foreach (ActivityRecord record in firstPage)
        {
            if (!displayed.Add(record.ActivityId)) continue;
            next.Add(known.TryGetValue(record.ActivityId, out var existing) && existing.Record == record
                ? existing.Row
                : createRow(record));
        }
        foreach (T row in rows)
        {
            if (displayed.Add(recordOf(row).ActivityId)) next.Add(row);
        }

        for (int index = 0; index < next.Count; index++)
        {
            if (index < rows.Count)
            {
                if (!ReferenceEquals(rows[index], next[index]))
                    rows[index] = next[index];
            }
            else
            {
                rows.Add(next[index]);
            }
        }
        while (rows.Count > next.Count)
            rows.RemoveAt(rows.Count - 1);
    }
}

/// <summary>
/// Pure reconciliation of the accumulated conflict records with observed
/// pages: records follow ids (a resolution change updates its entry in place),
/// and a terminal head is the complete listing — records it did not carry are
/// gone, so no stale Resolve row ever survives.
/// </summary>
public static class TrayConflictRecords
{
    public static void ApplyHead(IList<ConflictRecord> records, IReadOnlyList<ConflictRecord> head, bool terminal)
    {
        var headIds = new HashSet<Guid>();
        foreach (ConflictRecord record in head)
        {
            headIds.Add(record.ConflictId);
            int at = IndexOf(records, record.ConflictId);
            if (at >= 0) records[at] = record;
            else records.Add(record);
        }
        if (!terminal) return;
        for (int index = records.Count - 1; index >= 0; index--)
        {
            if (!headIds.Contains(records[index].ConflictId)) records.RemoveAt(index);
        }
    }

    public static void ApplyContinuation(IList<ConflictRecord> records, IReadOnlyList<ConflictRecord> page)
    {
        foreach (ConflictRecord record in page)
        {
            int at = IndexOf(records, record.ConflictId);
            if (at >= 0) records[at] = record;
            else records.Add(record);
        }
    }

    /// <summary>
    /// Keeps only the records a completed rebased traversal observed: the
    /// traversal from the fresh head down to its end is the complete current
    /// listing below the head, so records it never reobserved are gone — no
    /// stale Resolve row survives a listing that no longer contains it.
    /// </summary>
    public static void PruneTo(IList<ConflictRecord> records, IReadOnlyCollection<Guid> observed)
    {
        for (int index = records.Count - 1; index >= 0; index--)
        {
            if (!observed.Contains(records[index].ConflictId)) records.RemoveAt(index);
        }
    }

    private static int IndexOf(IList<ConflictRecord> records, Guid conflictId)
    {
        for (int index = 0; index < records.Count; index++)
        {
            if (records[index].ConflictId == conflictId) return index;
        }
        return -1;
    }
}

/// <summary>
/// Pure cursor/overlap bookkeeping for a secondary listing whose rows only
/// accumulate (the conflicts list). A terminal head is the complete listing and
/// clears the tail; an unchanged exhausted feed stays exhausted; growth
/// rebases an exhausted feed onto the fresh cursor, and a head disjoint from
/// everything loaded rebases a live tail onto its continuation so the gap is
/// paged instead of skipped.
/// </summary>
public sealed class TrayTailPaging
{
    private readonly HashSet<Guid> _seen = new();
    private readonly HashSet<Guid> _lastHead = new();
    private readonly List<Guid> _lastHeadOrder = new();
    private bool _lastHeadTerminal;
    private string? _lastHeadCursor;

    /// <summary>
    /// True while the cursor follows the head's own continuation — a rebase
    /// hands it over and it stays head-owned through every following head
    /// until a continuation actually lands. Tracked separately from the
    /// retained rows.
    /// </summary>
    private bool _cursorFromHead = true;

    /// <summary>The ids observed by the traversal of the current base; rows the
    /// caller keeps that it never reobserves are obsolete once it ends (see
    /// <see cref="ApplyContinuation"/>).</summary>
    private HashSet<Guid>? _rebaseTraversal;

    /// <summary>True while the traversal follows heads — no continuation has
    /// landed since the base — so a head that replaces the previous one
    /// replaces the base and restarts the traversal with it.</summary>
    private bool _traversalHeadPhase;

    /// <summary>Cursor past every loaded page; null when nothing more can load.</summary>
    public string? Cursor { get; private set; }

    /// <summary>True once the user paged past the first page.</summary>
    public bool PagedBeyondFirst { get; private set; }

    /// <summary>True when the loaded pages end at a continuation cursor.</summary>
    public bool HasMore => Cursor is not null;

    /// <summary>Forgets the paging state (a fresh selection starts from its first page).</summary>
    public void Reset()
    {
        _seen.Clear();
        _lastHead.Clear();
        _lastHeadTerminal = false;
        _lastHeadCursor = null;
        Cursor = null;
        PagedBeyondFirst = false;
        _cursorFromHead = true;
        _rebaseTraversal = null;
        _traversalHeadPhase = false;
    }

    /// <summary>Applies one observed first page (its ids in order) and its cursor.</summary>
    public void ApplyHead(IReadOnlyList<Guid> ids, string? nextCursor)
    {
        bool grew = ids.Any(id => !_seen.Contains(id) && !_lastHead.Contains(id));
        bool overlaps = ids.Any(id => _seen.Contains(id) || _lastHead.Contains(id));
        bool previousHeadTerminal = _lastHeadTerminal;
        bool previousHeadNonempty = _lastHead.Count > 0;
        string? previousHeadCursor = _lastHeadCursor;
        // The head itself moved: its boundary (the id set) or its continuation
        // differs from the previous one — a slid head whose ids were all seen
        // in older pages still reopens an exhausted feed onto its
        // continuation, while an actually unchanged head keeps the exhaustion
        // the user reached by paging closed.
        bool headChanged = previousHeadCursor != nextCursor
            || previousHeadNonempty != (ids.Count > 0)
            || ids.Count != _lastHead.Count
            || ids.Any(id => !_lastHead.Contains(id));
        // A forward slide — the head window moved down past the previous
        // head's first id, dropped an earlier member while a later one is
        // retained (an interior deletion), or dropped a member while
        // extending past its end — is a moved listing, not growth prepended
        // to or appended onto an intact head: its own continuation addresses
        // the unseen records behind it and the cursor follows it instead of
        // skipping them. A prepend that only truncates the old head's suffix,
        // and growth onto an intact head, keep the tail cursor.
        int lastRetainedIndex = -1;
        for (int index = 0; index < _lastHeadOrder.Count; index++)
        {
            if (ids.Contains(_lastHeadOrder[index])) lastRetainedIndex = index;
        }
        bool interiorDeletion = false;
        for (int index = 0; index < lastRetainedIndex; index++)
        {
            if (!ids.Contains(_lastHeadOrder[index]))
            {
                interiorDeletion = true;
                break;
            }
        }
        bool headSlid = ids.Count > 0
            && previousHeadNonempty
            && (interiorDeletion
                || (!_lastHead.Contains(ids[^1]) && _lastHead.Any(id => !ids.Contains(id))));
        foreach (Guid id in ids) _seen.Add(id);
        _lastHead.Clear();
        _lastHeadOrder.Clear();
        foreach (Guid id in ids)
        {
            _lastHead.Add(id);
            _lastHeadOrder.Add(id);
        }
        _lastHeadTerminal = nextCursor is null;
        _lastHeadCursor = nextCursor;

        if (nextCursor is null)
        {
            PagedBeyondFirst = false;
            Cursor = null;
            _cursorFromHead = true;
            _rebaseTraversal = null;
            _traversalHeadPhase = false;
            // A terminal head is the complete listing: the seen set is that
            // listing, not the union of every id ever observed — a pruned id
            // must never later count as overlap against rows that are gone.
            _seen.Clear();
            foreach (Guid id in ids) _seen.Add(id);
            return;
        }
        // A previously nonempty head turning into an empty nonterminal one —
        // or an empty head moving to a different continuation — is a changed
        // listing whose continuation addresses unseen records: the cursor
        // rebases onto it whether the old tail was live or exhausted (keeping
        // the old cursor would skip those records), exactly once per observed
        // transition. An unchanged listing preserves its state.
        bool emptyHeadChanged = ids.Count == 0
            && (previousHeadNonempty || previousHeadCursor != nextCursor);
        if (_cursorFromHead
            || headSlid
            || (Cursor is null && (grew || previousHeadTerminal || !PagedBeyondFirst || headChanged))
            || (Cursor is not null && ((!overlaps && grew) || emptyHeadChanged)))
        {
            // An exhausted feed rebases its continuation on the fresh cursor on
            // evidence of growth - or when no user continuation was exhausted:
            // the first head's supplied cursor is honored even with no new id
            // (an initially empty listing can still page), and a head that
            // claimed completeness and again carries a continuation is direct
            // evidence of another page. Until the user has actually paged, the
            // refreshed head's cursor is the live one; and once rebased onto a
            // head, the cursor stays head-owned until a continuation actually
            // lands — every following head's own continuation is adopted
            // instead of a stale one. While the cursor follows heads, a head
            // that replaces the previous one replaces the base too and the
            // traversal restarts with it; after a continuation lands, further
            // observations extend the open traversal.
            if (!_cursorFromHead || _rebaseTraversal is null || _traversalHeadPhase) OpenTraversal(ids);
            else ExtendTraversal(ids);
            Cursor = nextCursor;
            _cursorFromHead = true;
        }
        else
        {
            ExtendTraversal(ids);
        }
    }

    /// <summary>
    /// Applies one observed continuation page and advances the cursor.
    /// Returns the ids a rebased traversal observed when this page ended it —
    /// the caller prunes rows the traversal never reobserved — or null when no
    /// such traversal completed.
    /// </summary>
    public IReadOnlyCollection<Guid>? ApplyContinuation(IReadOnlyList<Guid> ids, string? nextCursor)
    {
        foreach (Guid id in ids) _seen.Add(id);
        PagedBeyondFirst = true;
        Cursor = nextCursor;
        _cursorFromHead = false;
        if (_rebaseTraversal is not { } traversal) return null;
        _traversalHeadPhase = false;
        foreach (Guid id in ids) traversal.Add(id);
        if (nextCursor is not null) return null;
        _rebaseTraversal = null;
        // The completed traversal is the complete listing below the head: the
        // seen set is rebuilt from it so pruned ids stop counting as overlap.
        _seen.Clear();
        foreach (Guid id in traversal) _seen.Add(id);
        return traversal;
    }

    private void OpenTraversal(IReadOnlyList<Guid> ids)
    {
        _rebaseTraversal = new HashSet<Guid>();
        _traversalHeadPhase = true;
        ExtendTraversal(ids);
    }

    private void ExtendTraversal(IReadOnlyList<Guid> ids)
    {
        if (_rebaseTraversal is not { } traversal) return;
        foreach (Guid id in ids) traversal.Add(id);
    }
}

/// <summary>
/// The selection's own display-work cancellation: one source per selected
/// connection. Switching selections cancels the previous drive's in-flight
/// display requests — its polled head and its refills — so they can never keep
/// the display lane (and the explicit refresh queued behind it) busy for a
/// drive the user already left. The account-wide status walk and the readiness
/// probes take their own tokens and are untouched. Pure so the protocol tests
/// pin the ownership.
/// </summary>
public sealed class TraySelectionWork
{
    private CancellationTokenSource _selection = new();

    /// <summary>The current selection's work token.</summary>
    public CancellationToken Token => _selection.Token;

    /// <summary>Links one attempt's own token (the pass's, the lifetime's) with
    /// the selection's: the attempt dies with either.</summary>
    public CancellationTokenSource Link(CancellationToken attempt) =>
        CancellationTokenSource.CreateLinkedTokenSource(attempt, _selection.Token);

    /// <summary>Moves to the next selection: the previous one's display work is
    /// cancelled, the new selection starts uncancelled.</summary>
    public void Switch()
    {
        _selection.Cancel();
        _selection = new CancellationTokenSource();
    }

    /// <summary>
    /// One attempt's cancellation exactly as the tray wires it: one
    /// disposable source linked to the deferred operation's owner, the
    /// attempt's visibility, and the issuing selection's own cancellation —
    /// so switching selections cancels the running attempt even without
    /// hiding. The link every retry and replay runs under; disposing it
    /// releases every registration at once.
    /// </summary>
    public CancellationTokenSource LinkAttempt(TrayDeferredActivitySlot slot, CancellationToken visibility) =>
        CancellationTokenSource.CreateLinkedTokenSource(slot.IssuingToken, visibility, _selection.Token);
}

/// <summary>One activity request deferred while the tray panel is hidden (a
/// Show-more click or a rejected head refill), with the operation whose reload
/// may consume its outcome.</summary>
public readonly record struct TrayDeferredActivityRequest(Guid ConnectionId, long Generation, string? Cursor, object? Operation = null)
{
    /// <summary>True when this is the exact request whose response was accepted.</summary>
    public bool Matches(Guid connectionId, long generation, string? cursor) =>
        ConnectionId == connectionId && Generation == generation && Cursor == cursor;

    /// <summary>True when the request belongs to another connection or session.</summary>
    public bool IsStaleFor(Guid connectionId, long generation) =>
        ConnectionId != connectionId || Generation != generation;
}

/// <summary>One dispatched refill: its request identity, its dispatch attempt
/// and the operation whose report may consume its outcome.</summary>
public readonly record struct TrayDispatchedReplay(TrayDeferredActivityRequest Request, object? Operation, long Attempt, Task<TrayListOutcome> Replay);

/// <summary>What one tray-panel reopen must load for the selection.</summary>
public enum TrayReopenAction
{
    /// <summary>Everything shown is already loaded.</summary>
    Nothing,
    /// <summary>The selection changed while hidden: reload every list.</summary>
    FullReload,
    /// <summary>Replay the deferred activity request, its cursor included.</summary>
    ReplayActivity,
    /// <summary>Only the history head is missing: request it alone.</summary>
    HistoryHead,
}

/// <summary>The reopen decision: the action, the request to replay (when any)
/// and whether the history head is missing.</summary>
public readonly record struct TrayReopenPlan(
    TrayReopenAction Action,
    TrayDeferredActivityRequest? Replay,
    bool RequestHistory)
{
    /// <summary>True when the deferred request survives this reopen — it is
    /// retained until that exact request is accepted or deliberately
    /// superseded, so a replay cancelled midway is replayed again.</summary>
    public bool KeepsDeferred => Action == TrayReopenAction.ReplayActivity;
}

/// <summary>
/// Pure reopen planning for the tray panel, free of WinUI types so the
/// protocol tests pin the exact rules the panel ships. A changed selection
/// reloads every list and supersedes anything deferred; an unchanged one never
/// resets its loaded activity and conflict pages just because the history head
/// is missing — only the missing head is requested; and a deferred request
/// replays its exact shape (cursor included), never downgraded to a head
/// refresh and never replayed against another connection or session.
/// </summary>
public static class TrayReopen
{
    public static TrayReopenPlan Plan(
        bool selectionDirty,
        TrayDeferredActivityRequest? deferred,
        Guid connectionId,
        long generation,
        bool historyLoaded)
    {
        if (selectionDirty)
            return new TrayReopenPlan(TrayReopenAction.FullReload, Replay: null, RequestHistory: false);
        if (deferred is { } request && !request.IsStaleFor(connectionId, generation))
            return new TrayReopenPlan(TrayReopenAction.ReplayActivity, request, RequestHistory: !historyLoaded);
        if (!historyLoaded)
            return new TrayReopenPlan(TrayReopenAction.HistoryHead, Replay: null, RequestHistory: true);
        return new TrayReopenPlan(TrayReopenAction.Nothing, Replay: null, RequestHistory: false);
    }
}

/// <summary>
/// The deferred activity-request slot behind the tray's hide/reopen replay.
/// The exact request is stored before any branch decides to run or defer it —
/// even a visible replay can be cancelled by the next hide — and it is
/// retained until that exact request is accepted or deliberately superseded.
/// A deferred continuation retires as soon as the feed's cursor moves past it
/// (a head refill replaced it or the feed is terminal), because replaying it
/// would page from an obsolete position. A refill that a dying request's slot
/// blocked records a hand-off so it runs when the slot releases instead of
/// being lost at that reopen. Pure so the protocol tests pin the exact rules
/// the panel ships.
/// </summary>
public sealed class TrayDeferredActivitySlot
{
    /// <summary>The request still owed, if any.</summary>
    public TrayDeferredActivityRequest? Current { get; private set; }

    private readonly HashSet<(TrayRequestKind Kind, Guid ConnectionId, long Generation)> _handoff = new();
    private CancellationTokenSource? _operation;
    private object? _operationOwner;

    /// <summary>
    /// The cancellation the deferred request was issued under — the issuing
    /// load's or command's, never one attempt's visibility. The deferred
    /// operation owns the source until it is superseded or retired: every
    /// attempt links it with the visibility current at that attempt, so hiding
    /// cancels only the running attempt and switching selection cancels the
    /// replay itself.
    /// </summary>
    public CancellationToken IssuingToken => _operation?.Token ?? default;

    /// <summary>
    /// One attempt's cancellation: the operation-owned source linked with the
    /// visibility of this attempt — identical for the immediate retry and a
    /// reopened replay, so a supersession cancels whichever of them is
    /// running.
    /// </summary>
    public CancellationTokenSource LinkAttempt(CancellationToken visibility) =>
        CancellationTokenSource.CreateLinkedTokenSource(IssuingToken, visibility);

    /// <summary>
    /// The operation whose reload may consume this request's replay outcome —
    /// the reload that issued the deferred request, identified by operation,
    /// not just by connection, generation and cursor.
    /// </summary>
    public object? Operation => _operationOwner;

    /// <summary>
    /// Stores the exact request before any run-or-defer branch. A head refill
    /// never displaces an owed continuation — the click is kept until its
    /// success, a full reload, or an applied head that invalidates its cursor
    /// — while a newer click replaces the older one.
    ///
    /// The owner source is reused for the same deferred operation: a stale-
    /// rejected replay re-stores its own request, and cancelling the source
    /// behind the token it links to would cancel every later reopen of a
    /// still-valid request before it could send. Only a different operation
    /// takes over the slot — the displaced owner is retired without
    /// cancelling, so an outcome already being produced for its operation
    /// still lands — and only supersession or retirement cancels an owner.
    /// </summary>
    public void Store(Guid connectionId, long generation, string? cursor, CancellationToken issuingToken = default, object? operation = null)
    {
        if (cursor is null && Current is { } owed && owed.Cursor is not null) return;
        var request = new TrayDeferredActivityRequest(connectionId, generation, cursor, operation);
        if (_operation is not null && ReferenceEquals(_operationOwner, operation))
        {
            Current = request;
            return;
        }
        Current = request;
        _operationOwner = operation;
        CancellationTokenSource? displaced = _operation;
        _operation = CancellationTokenSource.CreateLinkedTokenSource(issuingToken);
        displaced?.Dispose();
    }

    /// <summary>Retires the deferred request only when its exact response landed.</summary>
    public void Accept(Guid connectionId, long generation, string? cursor)
    {
        if (Current is { } request && request.Matches(connectionId, generation, cursor))
            Current = null;
    }

    /// <summary>
    /// Retires the deferred request itself — it was accepted, became stale, or
    /// there is nothing left to replay — while an outcome already tracked for
    /// the issuing reload is retained until consumed. This is a retirement:
    /// the owner source is cancelled and disposed here and nowhere else but an
    /// actual supersession.
    /// </summary>
    public void RetireRequest()
    {
        Current = null;
        CancelOwner();
    }

    /// <summary>
    /// Retires everything deferred and cancels the running replay: a reload or
    /// a selection change supersedes the deferred work outright.
    /// </summary>
    public void Supersede()
    {
        Current = null;
        _handoff.Clear();
        _replays.Clear();
        CancelOwner();
    }

    /// <summary>Retires the retained replay outcome of one operation once its
    /// issuing reload consumed it; another operation's outcome is untouched.</summary>
    public void RetireOutcome(object? operation) => _replays.Remove(operation ?? NoOperation);

    private void CancelOwner()
    {
        CancellationTokenSource? owner = _operation;
        _operation = null;
        _operationOwner = null;
        owner?.Cancel();
        owner?.Dispose();
    }

    /// <summary>
    /// Retires a deferred continuation whose cursor no longer addresses the
    /// feed: a successful head refill replaced it or made the feed terminal.
    /// A deferred head refresh (no cursor) always survives.
    /// </summary>
    public void ReconcileFeed(string? feedCursor)
    {
        if (Current is { } request && request.Cursor is not null && request.Cursor != feedCursor)
            Current = null;
    }

    /// <summary>The refill for this exact request slot could not start.</summary>
    public void Blocked(TrayRequestKind kind, Guid connectionId, long generation) =>
        _handoff.Add((kind, connectionId, generation));

    /// <summary>
    /// True once for the waiting work of the slot that just released: only the
    /// refill blocked on this exact request runs — a failed replay may never
    /// consume another list's hand-off and restart itself in a loop.
    /// </summary>
    public bool TakeHandoff(TrayRequestKind kind, Guid connectionId, long generation) =>
        _handoff.Remove((kind, connectionId, generation));

    private static readonly object NoOperation = new();

    private readonly Dictionary<object, (TrayDeferredActivityRequest Request, Task<TrayListOutcome> Replay, long Attempt)> _replays =
        new(ReferenceEqualityComparer.Instance);

    private long _nextAttempt;

    /// <summary>
    /// The dispatch-attempt id of a replacement the caller is about to start:
    /// attempts order every dispatch, so a join may never reach a replay at or
    /// before the joiner's own attempt — that task may be the very run waiting
    /// on the joiner, and awaiting it would deadlock the display lane with no
    /// pipe timeout to break the cycle.
    /// </summary>
    public long NextDispatchAttempt() => ++_nextAttempt;

    /// <summary>
    /// Tracks the replay started for the deferred request under the operation
    /// that issued the deferred one, so that reload — and only that reload —
    /// consumes its outcome instead of reporting the cancellation the replay
    /// replaced. A newer attempt under the same operation replaces the older
    /// one; another operation's tracked outcome (a Show-more retry over a
    /// reload's already-successful replay) never displaces it, and a refused
    /// admission — an attempt that never ran — is not an attempt at all: it
    /// may never displace the replacement already running in its place. A
    /// caller that pre-allocated the attempt it runs under passes it;
    /// otherwise one is allocated here.
    /// </summary>
    public void TrackReplay(TrayDeferredActivityRequest request, Task<TrayListOutcome> replay, object? operation, long attempt = 0)
    {
        object key = operation ?? NoOperation;
        if (replay.IsCompletedSuccessfully && replay.Result == TrayListOutcome.Skipped && _replays.ContainsKey(key))
            return;
        _replays[key] = (request, replay, attempt == 0 ? NextDispatchAttempt() : attempt);
    }

    /// <summary>
    /// The replay for this exact request under the operation that issued the
    /// deferred one, if any: its outcome is the reload's activity outcome. The
    /// outcome is retained even after the replay completed — the reload's
    /// aggregation may still be running and must count it — until a deliberate
    /// supersession or that operation's own consumption. An operation that did
    /// not issue the deferred request (a poll) never joins another one's
    /// replay, and a replay at or before the caller's own dispatch attempt is
    /// never joined — it may be the very run waiting on this one.
    /// </summary>
    public Task<TrayListOutcome>? JoinReplay(object? operation, Guid connectionId, long generation, string? cursor, long attempt = 0)
    {
        if (_replays.TryGetValue(operation ?? NoOperation, out var active)
            && active.Attempt > attempt
            && active.Request.Matches(connectionId, generation, cursor))
            return active.Replay;
        return null;
    }

    /// <summary>
    /// The replacement this retry must join instead of racing: only a replay
    /// still running for this exact request counts as a dispatch target. A
    /// completed outcome — a previous click's recorded failure — is retained
    /// for the issuing reload's report and never served to a later request in
    /// its place: a later click needing a refill sends its own replacement.
    /// </summary>
    public Task<TrayListOutcome>? JoinRunningReplay(object? operation, Guid connectionId, long generation, string? cursor, long attempt = 0) =>
        JoinReplay(operation, connectionId, generation, cursor, attempt) is { IsCompleted: false } running ? running : null;

    /// <summary>
    /// Whether a retry may dispatch its own replacement right now: it must
    /// still be visible, still run under the owner and selection it was issued
    /// for, and still own its request's slot. Otherwise the request stays owed
    /// for the reopen — a hidden panel sends nothing, ever.
    /// </summary>
    public static bool CanDispatch(
        bool panelVisible, long selectionRevision, long capturedSelection,
        CancellationToken currentOwner, CancellationToken capturedOwner,
        TrayDeferredActivityRequest? current, Guid connectionId, long generation, string? cursor) =>
        panelVisible
        && selectionRevision == capturedSelection
        && currentOwner == capturedOwner
        && current is { } owed
        && owed.Matches(connectionId, generation, cursor);

    /// <summary>
    /// Decides what a retry does with the replay its own release dispatched:
    /// it settles this request only when the dispatched replay is this exact
    /// request under the same operation — and dispatched after this attempt,
    /// never the attempt itself or an earlier one. A release that dispatched a
    /// different request's replay (an owed head released behind a click's
    /// continuation) frees the slot first and the caller revalidates the cursor
    /// and dispatches its own owed replacement instead of crediting the other
    /// request's result to this one.
    /// </summary>
    public static Task<TrayListOutcome>? OwnDispatch(
        TrayDispatchedReplay? released, object? operation, Guid connectionId, long generation, string? cursor, long attempt = 0) =>
        released is { } dispatched
            && dispatched.Attempt > attempt
            && dispatched.Request.Matches(connectionId, generation, cursor)
            && ReferenceEquals(dispatched.Operation, operation)
            ? dispatched.Replay
            : null;
}

/// <summary>
/// The live state one retry attempt observes. Passed in so the retry flow is
/// pure and the protocol tests drive the exact sequence the loader ships.
/// </summary>
public sealed record TrayRetryView(
    Func<bool> IsStale,
    Func<string?> FeedCursor,
    Func<bool> IsPanelVisible,
    Func<long> SelectionRevision,
    Func<CancellationToken> VisibilityToken);

/// <summary>
/// The retry flow behind the tray's stale-rejected activity refill: the exact
/// decision sequence the loader runs — consume the matching dispatch, wait out
/// a foreign hand-off, defer while hidden or superseded, or send one
/// replacement — with every dispatch identified by its attempt, so a replay
/// never joins the very run waiting on it (a cyclic hand-off no pipe timeout
/// would break). Free of WinUI types so the protocol tests drive the flow the
/// loader ships and capture its sends at the transport.
/// </summary>
public static class TrayRetryFlow
{
    /// <summary>
    /// Runs one replacement refill for a still-current request shape and
    /// returns the replacement's outcome. A dispatch matching this exact
    /// request — the replacement this attempt's own release started, or a
    /// strictly later one — is consumed first, before any cursor-eligibility
    /// check or a new store: its outcome is this attempt's outcome (a success
    /// advanced the cursor and retired the owed request, and storing again
    /// would owe an already-accepted request to the next reopen). Hidden, the
    /// exact request is retained for the reopen and the refill is reported as
    /// deferred — never counted as accepted.
    /// </summary>
    public static async Task<TrayListOutcome> RetryAsync(
        TrayDeferredActivitySlot slot,
        TraySelectionWork selection,
        TrayDeferredActivityRequest request,
        CancellationToken issuingToken,
        long attempt,
        TrayDispatchedReplay? releasedReplay,
        TrayRetryView view,
        Func<TrayDeferredActivityRequest, long, CancellationToken, Task<TrayListOutcome>> send)
    {
        if (releasedReplay is { } released
            && TrayDeferredActivitySlot.OwnDispatch(released, request.Operation, request.ConnectionId, request.Generation, request.Cursor, attempt) is { } own)
        {
            return await own;
        }
        if (slot.JoinReplay(request.Operation, request.ConnectionId, request.Generation, request.Cursor, attempt) is { } matched)
        {
            return await matched;
        }
        if (view.IsStale()) return TrayListOutcome.Cancelled;
        if (request.Cursor is not null && view.FeedCursor() != request.Cursor) return TrayListOutcome.Cancelled;
        // The exact request is stored — with the load or command token it was
        // issued under (never one attempt's visibility) and the operation whose
        // reload may later consume its outcome — before any run-or-defer
        // branch.
        slot.Store(request.ConnectionId, request.Generation, request.Cursor, issuingToken, request.Operation);
        if (!view.IsPanelVisible()) return TrayListOutcome.Deferred;
        // The owner and selection this request runs under, captured before
        // any wait: every later dispatch revalidates both — a switch that
        // reproduced the same drive/generation/cursor under another owner, or
        // a different selection now displayed, never runs this attempt's
        // request.
        CancellationToken capturedOwner = slot.IssuingToken;
        long capturedSelection = view.SelectionRevision();
        CancellationToken capturedVisibility = view.VisibilityToken();
        // This attempt's own release may have dispatched a refill that is not
        // this request (an owed head behind a click's continuation): it is
        // awaited as a foreign hand-off, and only afterwards is the matching
        // dispatch for this exact request consumed — its outcome may already
        // have landed while the foreign replay ran.
        if (releasedReplay is { } foreign)
        {
            await foreign.Replay;
            if (view.SelectionRevision() == capturedSelection
                && slot.JoinReplay(request.Operation, request.ConnectionId, request.Generation, request.Cursor, attempt) is { } dispatched)
            {
                return await dispatched;
            }
            if (view.IsStale()) return TrayListOutcome.Cancelled;
            if (request.Cursor is not null && view.FeedCursor() != request.Cursor) return TrayListOutcome.Cancelled;
            // The wait outlived this attempt's visibility: the new opening
            // owns the dispatch and the request stays owed for its plan.
            if (view.VisibilityToken() != capturedVisibility) return TrayListOutcome.Deferred;
            // The wait outlived this attempt's selection or the owner was
            // replaced: the request stays owed for the reopen instead of
            // sending under another owner or selection.
            if (!TrayDeferredActivitySlot.CanDispatch(
                view.IsPanelVisible(), view.SelectionRevision(), capturedSelection,
                slot.IssuingToken, capturedOwner,
                slot.Current, request.ConnectionId, request.Generation, request.Cursor))
            {
                return TrayListOutcome.Deferred;
            }
        }
        // One path starts the replacement and retains its task: the attempt
        // runs under the operation-owned cancellation linked with this
        // attempt's visibility and the issuing selection's own cancellation,
        // exactly like a reopened replay.
        return await DispatchReplay(slot, selection, request, view.VisibilityToken(), send).Replay;
    }

    /// <summary>
    /// Runs the deferred request as a replay under a fresh dispatch attempt:
    /// its outcome is tracked for the issuing reload, and the run links the
    /// issuing load's or command's cancellation — carried with the request,
    /// never the old visibility — with the visibility current at the replay.
    /// </summary>
    public static TrayDispatchedReplay DispatchReplay(
        TrayDeferredActivitySlot slot,
        TraySelectionWork selection,
        TrayDeferredActivityRequest request,
        CancellationToken visibility,
        Func<TrayDeferredActivityRequest, long, CancellationToken, Task<TrayListOutcome>> send)
    {
        long attempt = slot.NextDispatchAttempt();
        return new TrayDispatchedReplay(request, request.Operation, attempt, RunReplayAsync(slot, selection, request, visibility, attempt, send));
    }

    private static async Task<TrayListOutcome> RunReplayAsync(
        TrayDeferredActivitySlot slot,
        TraySelectionWork selection,
        TrayDeferredActivityRequest request,
        CancellationToken visibility,
        long attempt,
        Func<TrayDeferredActivityRequest, long, CancellationToken, Task<TrayListOutcome>> send)
    {
        using var linked = selection.LinkAttempt(slot, visibility);
        Task<TrayListOutcome> run = send(request, attempt, linked.Token);
        slot.TrackReplay(request, run, request.Operation, attempt);
        return await run;
    }

    /// <summary>
    /// The activity part of one panel reopen, exactly as the view model runs
    /// it: plan the reopen, retire what the plan does not keep, hand the
    /// deferred request off to its own release while one still owns the feed
    /// slot, and otherwise dispatch its replay. The dispatched refill — when
    /// one runs — is returned.
    /// </summary>
    public static TrayDispatchedReplay? ReopenActivity(
        TrayDeferredActivitySlot slot,
        TraySelectionWork selection,
        bool selectionDirty,
        Guid connectionId,
        long generation,
        bool historyLoaded,
        Func<Guid, long, bool> feedInFlight,
        CancellationToken visibility,
        Func<TrayDeferredActivityRequest, long, CancellationToken, Task<TrayListOutcome>> send,
        out TrayReopenPlan plan)
    {
        plan = TrayReopen.Plan(selectionDirty, slot.Current, connectionId, generation, historyLoaded);
        // The deferred request is retained until its exact request is accepted
        // or deliberately superseded: a replay the next hide cancels is
        // replayed again on the reopen after it. Only the request itself
        // retires here — an outcome the issuing reload is still aggregating is
        // retained until consumed.
        if (!plan.KeepsDeferred) slot.RetireRequest();
        if (plan.Action != TrayReopenAction.ReplayActivity) return null;
        TrayDeferredActivityRequest replay = plan.Replay!.Value;
        // A dying request still owns the feed slot: the replay hands off to
        // its release instead of racing it with a second admission.
        if (feedInFlight(replay.ConnectionId, replay.Generation))
        {
            slot.Blocked(TrayRequestKind.Activity, replay.ConnectionId, replay.Generation);
            return null;
        }
        return DispatchReplay(slot, selection, replay, visibility, send);
    }
}

/// <summary>What one delivered list response may do to the tray surface.</summary>
public enum TrayResponseDisposition
{
    /// <summary>Superseded stamp or retired session: dead on arrival.</summary>
    Dead,
    /// <summary>Evidence predates a recovery or a newer probe: nothing applies
    /// and the displayed head refills.</summary>
    StaleEvidence,
    /// <summary>Valid for its drive only: the evidence records and the drive's
    /// recorded error clears, but the rows belong to another selection.</summary>
    DriveOnly,
    /// <summary>Valid and displayed: everything applies.</summary>
    Display,
}

/// <summary>
/// The acceptance rule every list loader shares, pure so the protocol tests
/// pin it exactly. The stamp, session-generation and evidence-freshness checks
/// decide whether the response is valid evidence for its drive — it then
/// records and clears that drive's recorded error even while another
/// connection is selected — and only the displayed rows and cursors
/// additionally gate on the selection still matching.
/// </summary>
public static class TrayResponsePolicy
{
    public static TrayResponseDisposition Decide(
        bool stampCurrent, bool sessionCurrent, bool evidenceFresh, bool selectionMatches)
    {
        if (!stampCurrent || !sessionCurrent) return TrayResponseDisposition.Dead;
        if (!evidenceFresh) return TrayResponseDisposition.StaleEvidence;
        return selectionMatches ? TrayResponseDisposition.Display : TrayResponseDisposition.DriveOnly;
    }
}

/// <summary>How one list request ended.</summary>
public enum TrayListOutcome
{
    /// <summary>The response was accepted for its drive.</summary>
    Accepted,
    /// <summary>Nothing was requested: the slot was occupied or the feature absent.</summary>
    Skipped,
    /// <summary>The request failed; its recorded error is on the surface.</summary>
    Failed,
    /// <summary>The request was cancelled or superseded before it could apply.</summary>
    Cancelled,
    /// <summary>The response was rejected as stale and its replacement refill
    /// is owed (deferred to a reopen when the panel is hidden) — never
    /// counted as accepted.</summary>
    Deferred,
}

/// <summary>What one selection reload confirmed across its lists.</summary>
public readonly record struct TrayReloadOutcome(int Accepted, int Skipped, int Failed, int Cancelled)
{
    /// <summary>Nothing was requested or confirmed.</summary>
    public static TrayReloadOutcome Nothing => default;

    /// <summary>Aggregates one reload's per-list outcomes. A deferred refill
    /// counts with the not-yet-applied outcomes, never as accepted.</summary>
    public static TrayReloadOutcome Of(params TrayListOutcome[] outcomes)
    {
        int accepted = 0, skipped = 0, failed = 0, cancelled = 0;
        foreach (TrayListOutcome outcome in outcomes)
        {
            switch (outcome)
            {
                case TrayListOutcome.Accepted: accepted++; break;
                case TrayListOutcome.Skipped: skipped++; break;
                case TrayListOutcome.Failed: failed++; break;
                default: cancelled++; break;
            }
        }
        return new TrayReloadOutcome(accepted, skipped, failed, cancelled);
    }

    /// <summary>True when every requested list was accepted.</summary>
    public bool Complete => Accepted > 0 && Skipped == 0 && Failed == 0 && Cancelled == 0;

    /// <summary>True when some lists refreshed and some did not.</summary>
    public bool Partial => Accepted > 0 && !Complete;

    /// <summary>True when no list refreshed.</summary>
    public bool NothingRefreshed => Accepted == 0;
}

/// <summary>What one explicit refresh confirmed for its issuing session.</summary>
public readonly record struct TrayRefreshOutcome(bool StatusConfirmed, TrayReloadOutcome Lists);

/// <summary>
/// The refresh report: the persistent record of a completed action. It names
/// only confirmed outcomes — never a reload that was skipped or that failed (a
/// skipped occupied slot or a recorded failure is not "refreshed") — and it is
/// stated in the past tense: a present freshness claim would go stale the
/// moment the session disconnects or a later status poll fails.
/// </summary>
public static class TrayRefreshReport
{
    public static string Text(bool statusConfirmed, TrayReloadOutcome lists) =>
        (statusConfirmed, lists.Complete, lists.Partial) switch
        {
            (true, true, _) => "Refreshed the lists and status.",
            (true, false, true) => "Status refreshed; some lists did not refresh.",
            (true, false, false) => "Status refreshed; the lists did not refresh.",
            (false, _, true) => "Status not refreshed; some lists refreshed.",
            (false, true, false) => "Status not refreshed; the other lists were refreshed.",
            _ => "Nothing was refreshed.",
        };
}

/// <summary>What one observed status did: changed the rows, confirmed them, or was rejected.</summary>
public enum TrayStatusApplyOutcome
{
    /// <summary>The records changed and the surface must reconcile its rows.</summary>
    Applied,
    /// <summary>A fresh full collection confirmed the retained rows exactly.</summary>
    Confirmed,
    /// <summary>Older, duplicate-not-confirming or contradictory: nothing is certified.</summary>
    Rejected,
}

/// <summary>
/// One status application's two facts, reported separately: what the rows
/// did, and whether this walk's ticket settled the status freshness. A late
/// reply can confirm the retained rows while a newer walk owns the freshness
/// (its collection failed first) — a collection that reports success must
/// certify both, never just the rows.
/// </summary>
public readonly record struct TrayStatusApplyResult(TrayStatusApplyOutcome Outcome, bool FreshnessSettled);

/// <summary>
/// Pure status bookkeeping behind the tray's generation/sequence-checked
/// status application: one truth for the observed account and connection
/// records, shared by the live <c>status_changed</c> stream and by the fresh
/// <c>get_status</c> results that visible polling and explicit refresh fetch.
/// A result older than the applied sequence is superseded and changes nothing,
/// so a delayed answer can never roll the surface back to stale state.
/// </summary>
public sealed class TrayStatusLedger
{
    private readonly Dictionary<Guid, ConnectionStatus> _records = new();

    /// <summary>
    /// The snapshot event the shared fresh-status path applies: an observed
    /// <c>get_status</c> result enters exactly where the live status stream
    /// does, carrying the result's own event sequence.
    /// </summary>
    public static StatusChangedEvent FromGetStatus(GetStatusResult status) => new()
    {
        Sequence = status.EventSequence,
        Snapshot = true,
        Account = status.Account,
        Changes = status.Connections,
    };

    /// <summary>True once any status has been applied in this sequence space.</summary>
    public bool HasStatus { get; private set; }

    /// <summary>Event sequence of the newest applied status.</summary>
    public ulong Sequence { get; private set; }

    /// <summary>Account state carried by the newest applied status.</summary>
    public AccountStatus? Account { get; private set; }

    /// <summary>Applied connection records by id.</summary>
    public IReadOnlyDictionary<Guid, ConnectionStatus> Records => _records;

    /// <summary>
    /// Starts a new sequence space because the provider session generation
    /// changed: the next observed status applies unconditionally. The retained
    /// records stay until the new session's snapshot replaces them.
    /// </summary>
    public void Reset()
    {
        HasStatus = false;
        Sequence = 0;
        Account = null;
    }

    /// <summary>
    /// Structural wire-content equality: record equality compares list
    /// members (Restrictions, scopes) by reference, so separately decoded but
    /// identical snapshots must be compared by their canonical wire form.
    /// </summary>
    private static bool SameWireContent<T>(T? left, T? right) where T : class
    {
        if (ReferenceEquals(left, right)) return true;
        if (left is null || right is null) return false;
        return ProtocolJson.SerializeCanonical(left).AsSpan()
            .SequenceEqual(ProtocolJson.SerializeCanonical(right));
    }

    /// <summary>
    /// True when the observation exactly confirms the applied state: every
    /// carried record equals the retained one (by wire content), a snapshot
    /// covers exactly the retained set, nothing is removed and the account is
    /// unchanged.
    /// </summary>
    private bool ConfirmsApplied(StatusChangedEvent status)
    {
        if (!SameWireContent(Account, status.Account)) return false;
        if (status.RemovedConnectionIds.Count > 0) return false;
        if (status.Snapshot && status.Changes.Count != _records.Count) return false;
        foreach (ConnectionStatus change in status.Changes)
        {
            if (!_records.TryGetValue(change.ConnectionId, out ConnectionStatus? retained) || !SameWireContent(retained, change))
                return false;
        }
        return true;
    }

    /// <summary>
    /// The exact status application the tray runs for one observed status,
    /// pairing the sequence bookkeeping with the readiness-evidence book. The
    /// outcome distinguishes rows changing (<see cref="TrayStatusApplyOutcome.Applied"/>)
    /// from a confirming full collection and from rejection — only applied or
    /// confirmed satisfies a waiting refresh; a rejected older or
    /// contradictory result certifies nothing (a contradictory one withdraws
    /// the evidence) while the rows stay on display. The result carries the
    /// freshness settlement separately from the row outcome: rows can confirm
    /// while a newer walk's failed collection owns the freshness, and only a
    /// settlement that landed may report the status as certified.
    ///
    /// Global evidence recovery comes only from a confirming full snapshot: a
    /// delta refreshes only the drives it carries and must never certify the
    /// rest of the retained status after a failed collection. An
    /// already-applied revision is superseded as data — the rows stay
    /// deduplicated and nothing rebuilds — and it certifies the retained rows
    /// only when a fresh full collection confirms them exactly.
    /// </summary>
    public TrayStatusApplyResult ApplyObserved(StatusChangedEvent status, TraySyncEvidenceBook evidence, bool freshCollection, long walkTicket = 0)
    {
        if (TryApply(status))
        {
            return new TrayStatusApplyResult(TrayStatusApplyOutcome.Applied,
                status.Snapshot && evidence.RecordWalkApplied(walkTicket));
        }
        if (freshCollection && status.Snapshot && HasStatus && status.Sequence == Sequence)
        {
            if (ConfirmsApplied(status))
                return new TrayStatusApplyResult(TrayStatusApplyOutcome.Confirmed, evidence.RecordWalkApplied(walkTicket));
            return new TrayStatusApplyResult(TrayStatusApplyOutcome.Rejected, evidence.RecordWalkFailed(walkTicket));
        }
        // A superseded or non-collection answer settles nothing at all: it
        // neither withdraws the evidence nor certifies it — only a collection
        // for the applied sequence can.
        return new TrayStatusApplyResult(TrayStatusApplyOutcome.Rejected, false);
    }

    /// <summary>
    /// Applies one observed status; false means it changes nothing because it
    /// is an already-applied revision or was superseded by a newer sequence. A
    /// duplicate revision is dead on arrival: reapplying it would rebuild the
    /// surface (and reload the selector's paged lists) with no new observation
    /// behind it. A snapshot replaces every record, a delta patches only what
    /// it carries.
    /// </summary>
    public bool TryApply(StatusChangedEvent status)
    {
        if (HasStatus && status.Sequence <= Sequence)
        {
            return false;
        }

        HasStatus = true;
        Sequence = status.Sequence;
        Account = status.Account;
        if (status.Snapshot)
        {
            _records.Clear();
        }
        foreach (Guid removed in status.RemovedConnectionIds)
        {
            _records.Remove(removed);
        }
        foreach (ConnectionStatus connection in status.Changes)
        {
            _records[connection.ConnectionId] = connection;
        }
        return true;
    }
}

/// <summary>
/// One poll or refresh pass's operations, exactly as the tray's commands run
/// them. Each step records its own failures and never throws; the runner gates
/// every continuation after an await on <see cref="IsCancelled"/>, so a disposed
/// or reconnected session never sees a pass continue against stale state.
/// </summary>
public sealed record TrayPassSteps
{
    /// <summary>True once the pass may no longer continue (disposed, or a new session generation).</summary>
    public required Func<bool> IsCancelled { get; init; }

    /// <summary>Session generation the steps were issued for (a walk only satisfies the same one).</summary>
    public required long SessionGeneration { get; init; }

    /// <summary>Refreshes the displayed activity head page and the conflicts for the selection.</summary>
    public required Func<CancellationToken, Task> RefreshActivity { get; init; }

    /// <summary>
    /// Collects a fresh status through the shared fresh-status path. The
    /// result is the explicit outcome: true only when the reply was observed
    /// and applied for this session — a collector observes cancellation to
    /// abort, and a reply that landed before the cancel still counts as
    /// delivered.
    /// </summary>
    public required Func<CancellationToken, Task<bool>> CollectStatus { get; init; }

    /// <summary>Records the bounded idle probe for every configured connection.</summary>
    public required Func<CancellationToken, Task> ProbeReadiness { get; init; }

    /// <summary>Reloads the selection's pages (explicit refresh only). The
    /// result is the per-list outcome: a skipped occupied slot or a recorded
    /// failure is not "refreshed", and a disconnected or selection-less
    /// session requests nothing.</summary>
    public required Func<CancellationToken, Task<TrayReloadOutcome>> ReloadSelection { get; init; }

    /// <summary>
    /// True while the selection the pass was issued for is still selected:
    /// the reload belongs to that selection, and one the user changed while
    /// the status walk ran reloads through its own trigger instead — this
    /// pass must not clear its loaded pages or continuations. The account-wide
    /// status collection still counts.
    /// </summary>
    public required Func<bool> SelectionCurrent { get; init; }
}

/// <summary>
/// Pure command-path coordinator behind the tray's poll and refresh commands,
/// free of WinUI types so the protocol tests drive the exact sequencing the
/// tray ships.
///
/// Polling and status collection run on decoupled lanes: every visible poll
/// refreshes the displayed activity bytes and the bounded readiness probes
/// without ever waiting for <c>get_status</c> (whose full residency walk a slow
/// drive can drag out), while the expensive status walk itself runs at most
/// once per <see cref="StatusRefreshEveryPolls"/> polls and on explicit refresh
/// — one walk at a time, joined rather than repeated.
///
/// The display lane serializes passes: a poll tick that lands while a pass runs
/// is coalesced (the next tick retries), whereas an explicit refresh is never
/// dropped — it joins the pass already running and then performs its reload.
/// </summary>
public sealed class TrayPassRunner
{
    /// <summary>Visible polls between two full <c>get_status</c> walks.</summary>
    public const int StatusRefreshEveryPolls = 6;

    private readonly Func<bool> _isCancelled;
    private Task _displayPass = Task.CompletedTask;
    private Task<bool> _statusWalk = Task.FromResult(false);
    private CancellationToken _statusWalkToken;
    private long _statusWalkGeneration = long.MinValue;
    private int _polls;

    public TrayPassRunner(Func<bool> isCancelled) => _isCancelled = isCancelled;

    /// <summary>True while a poll or refresh pass runs on the display lane.</summary>
    public bool IsPassRunning => !_displayPass.IsCompleted;

    /// <summary>True while a full status walk runs on the status lane.</summary>
    public bool IsStatusWalkRunning => !_statusWalk.IsCompleted;

    /// <summary>True while a walk is running whose token is still live.</summary>
    private bool IsWalkLive => !_statusWalk.IsCompleted && !_statusWalkToken.IsCancellationRequested;

    /// <summary>
    /// True while a live walk can deliver the given session's collection: a
    /// live token alone never proves the running walk belongs to the session
    /// now asking.
    /// </summary>
    private bool WalkDeliversFor(long generation) =>
        IsWalkLive && _statusWalkGeneration == generation;

    /// <summary>
    /// Runs one poll pass, or coalesces the display work when a pass is
    /// already running (polling repeats, so the next tick retries). A visible
    /// timer tick schedules and latches the status walk at the tick itself,
    /// independently of the display lane and under the caller's visibility
    /// token — even a tick whose display pass is coalesced still latches its
    /// due walk. Activity revisions never schedule one.
    /// </summary>
    public Task PollAsync(Func<TrayPassSteps> createSteps, CancellationToken cancellationToken, bool timerTick = true)
    {
        if (_isCancelled()) return Task.CompletedTask;
        if (timerTick && _polls++ % StatusRefreshEveryPolls == 0)
        {
            TrayPassSteps walkSteps = createSteps();
            if (!walkSteps.IsCancelled())
                StartStatusWalk(walkSteps, cancellationToken);
        }
        // The readiness probes are due at the tick and scheduled
        // independently of display admission: a display pass stuck on a slow
        // drive must never starve them — a previous idle probe is evidence
        // only while a fresh one is actually due and run.
        if (IsPassRunning)
        {
            StartProbes(createSteps(), cancellationToken);
            return Task.CompletedTask;
        }
        _displayPass = RunPollPassAsync(createSteps(), cancellationToken);
        StartProbes(createSteps(), cancellationToken);
        return _displayPass;
    }

    /// <summary>
    /// Runs one explicit refresh pass. It is never dropped: the status
    /// collection joins the status lane outside the display lane — a slow
    /// <c>get_status</c> must not freeze the timer's activity polling — and
    /// the reload alone reserves the display lane (joining any running pass)
    /// before it performs the requested reload. The steps are captured at
    /// issuing, so a reconnect while the refresh waits makes the old click a
    /// no-op instead of acting on the new session. The outcome reports only
    /// what was confirmed — a fresh status for the issuing session and a
    /// reload that actually ran — never an attempted or skipped reload, so
    /// the caller can say exactly what refreshed.
    /// </summary>
    public Task<TrayRefreshOutcome> RefreshAsync(Func<TrayPassSteps> createSteps, CancellationToken cancellationToken)
    {
        if (_isCancelled()) return Task.FromResult(new TrayRefreshOutcome(false, TrayReloadOutcome.Nothing));
        return RunRefreshPassAsync(createSteps(), cancellationToken);
    }

    private async Task<TrayRefreshOutcome> RunRefreshPassAsync(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        bool statusRefreshed = await CollectStatusAsync(steps, cancellationToken);
        if (_isCancelled() || steps.IsCancelled())
            return new TrayRefreshOutcome(statusRefreshed, TrayReloadOutcome.Nothing);
        Task<TrayReloadOutcome> reload = RunReloadPassAsync(_displayPass, steps, cancellationToken);
        _displayPass = reload;
        return new TrayRefreshOutcome(statusRefreshed, await reload);
    }

    private async Task<TrayReloadOutcome> RunReloadPassAsync(Task previousPass, TrayPassSteps steps, CancellationToken cancellationToken)
    {
        await previousPass;
        if (_isCancelled() || steps.IsCancelled()) return TrayReloadOutcome.Nothing;
        // The reload belongs to the selection the pass was issued for: one the
        // user changed mid-pass reloads through its own trigger, and this pass
        // must not clear its loaded pages or continuations.
        TrayReloadOutcome lists = steps.SelectionCurrent()
            ? await steps.ReloadSelection(cancellationToken)
            : TrayReloadOutcome.Nothing;
        if (_isCancelled() || steps.IsCancelled()) return lists;
        StartProbes(steps, cancellationToken);
        return lists;
    }

    private async Task RunPollPassAsync(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        if (steps.IsCancelled()) return;
        await steps.RefreshActivity(cancellationToken);
    }

    private Task _probePass = Task.CompletedTask;

    /// <summary>True while a readiness probe pass runs on the probe lane.</summary>
    public bool IsProbePassRunning => !_probePass.IsCompleted;

    /// <summary>The probe pass started last; it settles when the readiness
    /// probes finished.</summary>
    public Task ProbePass => _probePass;

    /// <summary>
    /// Starts the account-wide readiness probes on their own lane. They take
    /// their own tokens and never hold the display reservation: a slow drive's
    /// probe can neither block the selection's display work nor keep the lane
    /// the next poll or explicit refresh needs. One probe pass at a time —
    /// a tick while one runs retries on the next pass, like polling itself.
    /// </summary>
    private void StartProbes(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        if (!_probePass.IsCompleted) return;
        _probePass = RunProbesAsync(steps, cancellationToken);
    }

    private async Task RunProbesAsync(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        if (steps.IsCancelled()) return;
        await steps.ProbeReadiness(cancellationToken);
    }

    private Task<bool> InstallWalk(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        // Task, generation and token are installed together on every start
        // path: a stale token would make the live-walk gate misjudge the lane.
        _statusWalkToken = cancellationToken;
        _statusWalkGeneration = steps.SessionGeneration;
        _statusWalk = steps.CollectStatus(cancellationToken);
        return _statusWalk;
    }

    private async Task<bool> CollectStatusAsync(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        long generation = steps.SessionGeneration;
        Task<bool> watched = _statusWalk;
        long watchedGeneration = _statusWalkGeneration;

        if (!watched.IsCompleted && watchedGeneration == generation)
        {
            if (await watched) return true;
        }

        // The watched walk did not deliver — its collector observed
        // cancellation, or it belongs to another session. Recheck the issuing
        // session and the lane after every wait: a walk another trigger
        // started owns the lane until its outcome is known — accept it when it
        // delivered for this session, join it while it runs for this session,
        // and retry only when it cannot deliver.
        while (!steps.IsCancelled())
        {
            if (!ReferenceEquals(watched, _statusWalk))
            {
                watched = _statusWalk;
                watchedGeneration = _statusWalkGeneration;
                if (!watched.IsCompleted)
                {
                    if (watchedGeneration != generation) continue;
                    if (await watched && watchedGeneration == generation) return true;
                    continue;
                }
                if (watched.IsCompletedSuccessfully && watched.Result && watchedGeneration == generation) return true;
                continue;
            }
            // The walk this pass installs itself: its boolean is this
            // collection's outcome and is propagated — a rejected reply
            // certifies no fresh status and must be reported, never silently
            // treated as a confirmed snapshot.
            return await InstallWalk(steps, cancellationToken);
        }
        return false;
    }

    private void StartStatusWalk(TrayPassSteps steps, CancellationToken cancellationToken)
    {
        // One live walk per session at a time: a trigger while one runs joins
        // that walk instead of repeating the full residency walk. A cancelled
        // walk — or one for a retired session — delivers nothing and never
        // blocks a new one.
        if (WalkDeliversFor(steps.SessionGeneration)) return;
        InstallWalk(steps, cancellationToken);
    }
}

/// <summary>
/// Cancellation scope for one selection load. The load captures its token once
/// at creation and never touches the source again: a superseding load only
/// cancels (disposal is the running load's own business), so no continuation
/// between pages can ever observe a disposed source — the old shape read
/// <c>CancellationTokenSource.Token</c> after a superseding cancel had disposed
/// it and faulted the whole refresh.
/// </summary>
public sealed class TrayLoadScope : IDisposable
{
    private readonly CancellationTokenSource _cts;
    private readonly CancellationTokenSource _selection;

    public TrayLoadScope(CancellationToken lifetime, CancellationToken request)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(lifetime, request);
        Token = _cts.Token;
        // The selection-side cancellation: torn down when the scope is
        // superseded or the process ends, never by the visibility of one
        // attempt — a deferred replay links the visibility current at the
        // replay itself.
        _selection = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
        SelectionToken = _selection.Token;
    }

    /// <summary>The load's token, captured before the first await and safe to observe forever.</summary>
    public CancellationToken Token { get; }

    /// <summary>The load's own cancellation without any attempt's visibility:
    /// what a deferred request carries so its replay survives hiding.</summary>
    public CancellationToken SelectionToken { get; }

    /// <summary>True once the scope is cancelled (superseded by a newer load or torn down).</summary>
    public bool IsCancelled => Token.IsCancellationRequested;

    /// <summary>Cancels the running load; never disposes it.</summary>
    public void Cancel()
    {
        _cts.Cancel();
        _selection.Cancel();
    }

    /// <summary>Disposes the source; the captured token remains safe to observe.</summary>
    public void Dispose()
    {
        _cts.Dispose();
        _selection.Dispose();
    }
}
