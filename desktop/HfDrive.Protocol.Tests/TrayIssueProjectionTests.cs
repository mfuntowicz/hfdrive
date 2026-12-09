using System.Xml.Linq;
using HfDrive.Desktop.ViewModels;
using HfDrive.Protocol;
using Xunit;

namespace HfDrive.Protocol.Tests;

/// <summary>
/// Regression tests for the tray's issues/status projection, compiled from the
/// same <c>TrayIssueProjection.cs</c> source the tray ships. These cover the
/// consumer-visible contract: a failed history authorization followed by a
/// successful empty conflicts page must never read "No sync issues"; a recorded
/// connection error stays visible (even for a generic message) until a fresh
/// status drops it; a fresh success clears only its own request's error; a
/// superseded request's late success or failure is dead on arrival, so an
/// older in-flight page never erases a newer failure (or the reverse) in the
/// same session/connection; one
/// observed error is never shown on duplicate cards; permission guidance comes
/// from the typed error code, never from parsing message text; issue rows carry
/// only real conflict ids and navigate to the Connections/Operations surfaces;
/// and an empty activity queue while sync is blocked never looks healthy.
/// </summary>
public sealed class TrayIssueProjectionTests
{
    private static readonly Guid DriveA = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid DriveB = Guid.Parse("22222222-2222-4222-8222-222222222222");
    private static readonly Guid DriveC = Guid.Parse("33333333-3333-4333-8333-333333333333");
    private static readonly Guid ConflictId = Guid.Parse("ccccccc0-0000-4000-8000-000000000001");

    private const long SessionGeneration = 7;

    /// <summary>Builds one connection status; nullable fields are the real DTO fields.</summary>
    private static ConnectionStatus Drive(
        Guid connectionId,
        ConnectionState state = ConnectionState.UpToDate,
        ProtocolError? lastError = null) => new()
    {
        ConnectionId = connectionId,
        WorkspaceId = Guid.NewGuid(),
        Owner = new Owner
        {
            OwnerKind = OwnerKind.Personal,
            OwnerId = "owner",
            Namespace = "owner-ns",
            DisplayName = "Owner",
            Restrictions = Array.Empty<string>(),
            CanCreate = false,
        },
        Bucket = new Bucket
        {
            BucketId = "bucket-id",
            Name = "bucket",
            Namespace = "owner-ns",
            Visibility = Visibility.Private,
        },
        RootPath = $@"C:\sync\{connectionId:N}",
        Mode = ConnectionMode.Writable,
        Capability = CapabilityState.Writable,
        State = state,
        Pin = PinState.Unpinned,
        Hydration = HydrationState.Full,
        PendingFiles = 0,
        DirtyFiles = 0,
        ConflictFiles = 0,
        OnlineOnlyFiles = 0,
        PinnedFiles = 0,
        PendingUploadBytes = 0,
        LocalBytes = 0,
        StagingUsedBytes = 0,
        RangeCacheUsedBytes = 0,
        TransferMemoryUsedBytes = 0,
        LastError = lastError,
        UpdatedAt = "2026-01-01T00:00:00Z",
    };

    private static ConflictRecord Conflict(string name, ConflictResolution resolution = ConflictResolution.Unresolved) => new()
    {
        ConflictId = ConflictId,
        ItemId = Guid.NewGuid(),
        Kind = ConflictKind.Content,
        OriginalNames = new[] { name },
        DetectedAt = "2026-01-01T00:00:00Z",
        ResolutionState = resolution,
    };

    private static ActivityRecord FailedTransfer(Guid connectionId, string name, ProtocolError? error = null) => new()
    {
        ActivityId = Guid.NewGuid(),
        ConnectionId = connectionId,
        ItemName = name,
        Direction = ActivityDirection.Upload,
        Phase = ActivityPhase.Failed,
        BytesCompleted = 0,
        StartedAt = "2026-01-01T00:00:00Z",
        LastError = error,
    };

    private static TrayObservedError Error(ProtocolErrorCode? code, string message) =>
        new() { Code = code, Message = message };

    /// <summary>Issues one request for the drive and records its failure.</summary>
    private static TrayRequestStamp FailedRequest(
        TrayRequestErrorLog log, TrayRequestKind kind, TrayObservedError error, long generation = SessionGeneration)
    {
        TrayRequestStamp stamp = log.BeginRequest(DriveA, kind, generation);
        log.RecordFailure(stamp, error);
        return stamp;
    }

    /// <summary>Issues one request for the drive and accepts its fresh success.</summary>
    private static TrayRequestStamp SuccessfulRequest(
        TrayRequestErrorLog log, TrayRequestKind kind, long generation = SessionGeneration)
    {
        TrayRequestStamp stamp = log.BeginRequest(DriveA, kind, generation);
        log.ClearFreshSuccess(stamp);
        return stamp;
    }

    /// <summary>The exact projection the tray performs for one selection.</summary>
    private static IReadOnlyList<TrayIssueRow> Issues(
        TrayRequestErrorLog log,
        ConnectionStatus[] connections,
        ConflictRecord[]? conflicts = null,
        ActivityRecord[]? activities = null) =>
        TrayIssueProjection.Build(
            connections,
            log,
            SessionGeneration,
            conflicts ?? Array.Empty<ConflictRecord>(),
            activities ?? Array.Empty<ActivityRecord>(),
            connections.FirstOrDefault()?.ConnectionId);

    // ── The reported bug: failed history + empty conflicts stays an issue ──

    [Fact]
    public void FailedHistoryAuthorizationWithEmptyConflictsIsStillAnIssue()
    {
        var connection = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History,
            TrayObservedError.FromException(new ProtocolException(ProtocolErrorCode.PermissionDenied, "storage access denied")));

        // The conflicts request then succeeds with an empty page: it must not
        // erase the history authorization failure or claim "No sync issues".
        SuccessfulRequest(log, TrayRequestKind.Conflicts);

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        TrayIssueRow issue = Assert.Single(rows);

        Assert.Equal(TrayIssueKind.Connection, issue.Kind);
        Assert.Contains("recent changes", issue.Detail);
        Assert.Contains("bucket permissions and storage access keys", issue.Detail);
        Assert.Contains("storage access denied", issue.Detail);
        Assert.Equal("connections", issue.SectionTag);
        Assert.Equal(DriveA, issue.ConnectionId);
        Assert.Null(issue.ConflictId);
    }

    [Fact]
    public void RecordedConnectionErrorIsVisibleEvenWhenStateIsUpToDate()
    {
        // A generic recorded connection failure (no typed code) must remain
        // visible verbatim even though the state reads up to date and every
        // listing request recovered.
        var connection = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Internal,
            Message = "storage backend rejected the request",
        });
        var log = new TrayRequestErrorLog();
        SuccessfulRequest(log, TrayRequestKind.Activity);
        SuccessfulRequest(log, TrayRequestKind.History);
        SuccessfulRequest(log, TrayRequestKind.Conflicts);

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        TrayIssueRow issue = Assert.Single(rows);

        Assert.Equal(TrayIssueKind.Connection, issue.Kind);
        Assert.Contains("storage backend rejected the request", issue.Detail);
        Assert.Contains("The provider recorded an error", issue.Detail);
        Assert.Equal("connections", issue.SectionTag);
    }

    // ── Recovery clears only its own error ─────────────────────────────────

    [Fact]
    public void FreshSuccessClearsOnlyItsOwnErrorAndNotUnrelatedFailures()
    {
        var connection = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Internal,
            Message = "backend error",
        });
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History, Error(ProtocolErrorCode.PermissionDenied, "history denied"));
        FailedRequest(log, TrayRequestKind.Conflicts, Error(ProtocolErrorCode.Timeout, "conflicts timed out"));

        // Conflicts recover: only the conflicts error disappears.
        SuccessfulRequest(log, TrayRequestKind.Conflicts);
        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        Assert.Equal(2, rows.Count);
        Assert.DoesNotContain(rows, row => row.Detail.Contains("conflicts timed out"));
        Assert.Contains(rows, row => row.Detail.Contains("history denied"));
        Assert.Contains(rows, row => row.Detail.Contains("backend error"));

        // History recovers: only the history error disappears; the recorded
        // connection error is unrelated and stays until a fresh status drops it.
        SuccessfulRequest(log, TrayRequestKind.History);
        rows = Issues(log, new[] { connection });
        TrayIssueRow remaining = Assert.Single(rows);
        Assert.Contains("backend error", remaining.Detail);

        // A fresh status without the recorded error finally reports no issues.
        rows = Issues(log, new[] { Drive(DriveA) });
        Assert.Empty(rows);
    }

    [Fact]
    public void HistorySectionRecoversOnlyOnFreshSuccess()
    {
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History, Error(ProtocolErrorCode.PermissionDenied, "denied"));

        Assert.Contains("Couldn't load", TrayIssueProjection.HistoryStateText(0, responseAccepted: false, requestFailed: true));
        Assert.Equal("Loading committed history…",
            TrayIssueProjection.HistoryStateText(0, responseAccepted: false, requestFailed: false));

        SuccessfulRequest(log, TrayRequestKind.History);
        Assert.Equal("No committed changes yet.",
            TrayIssueProjection.HistoryStateText(0, responseAccepted: true, requestFailed: false));
    }

    // ── One observed error is never shown twice ────────────────────────────

    [Fact]
    public void IdenticalObservedErrorFromConnectionAndListingsIsOneCard()
    {
        var connection = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.PermissionDenied,
            Message = "denied",
        });
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History, Error(ProtocolErrorCode.PermissionDenied, "denied"));
        FailedRequest(log, TrayRequestKind.Conflicts, Error(ProtocolErrorCode.PermissionDenied, "denied"));

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        TrayIssueRow issue = Assert.Single(rows);

        Assert.Contains("The provider recorded an error", issue.Detail);
        Assert.Contains("recent changes and issues", issue.Detail);
        Assert.Contains("bucket permissions and storage access keys", issue.Detail);
    }

    [Fact]
    public void DistinctObservedErrorsRemainSeparateCards()
    {
        var connection = Drive(DriveA, lastError: new ProtocolError { Code = ProtocolErrorCode.Internal, Message = "backend error" });
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History, Error(ProtocolErrorCode.Timeout, "timed out"));

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        Assert.Equal(2, rows.Count);
        Assert.Contains(rows, row => row.Detail.Contains("backend error"));
        Assert.Contains(rows, row => row.Detail.Contains("timed out"));
    }

    // ── Session-generation freshness ───────────────────────────────────────

    [Fact]
    public void StaleSessionFailuresNeverSurfaceAndStaleSuccessNeverClears()
    {
        var connection = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        TrayRequestStamp stale = FailedRequest(log, TrayRequestKind.History, Error(null, "old session failure"), SessionGeneration - 1);

        // A failure from a previous session generation is never reported.
        Assert.Empty(Issues(log, new[] { connection }));

        // A stale success can never erase a current failure.
        FailedRequest(log, TrayRequestKind.History, Error(null, "current failure"));
        log.ClearFreshSuccess(stale);
        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        TrayIssueRow issue = Assert.Single(rows);
        Assert.Contains("current failure", issue.Detail);
    }

    // ── Superseded requests are dead (same generation and kind) ────────────

    [Fact]
    public void OlderSuccessAfterNewerFailureDoesNotEraseTheFailure()
    {
        var connection = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        TrayRequestStamp older = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        TrayRequestStamp newer = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        log.RecordFailure(newer, Error(ProtocolErrorCode.PermissionDenied, "denied"));
        Assert.False(log.IsCurrent(older));
        Assert.True(log.IsCurrent(newer));

        // The superseded in-flight page finally succeeds: it must not erase
        // the newer request's PermissionDenied in the same session/connection.
        log.ClearFreshSuccess(older);

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection });
        TrayIssueRow issue = Assert.Single(rows);
        Assert.Contains("denied", issue.Detail);
    }

    [Fact]
    public void OlderFailureAfterNewerSuccessIsIgnored()
    {
        var connection = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        TrayRequestStamp older = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        TrayRequestStamp newer = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        log.ClearFreshSuccess(newer);

        // The superseded request's late failure is dead on arrival: the newer
        // request's accepted success stands and nothing surfaces.
        log.RecordFailure(older, Error(null, "late failure"));

        Assert.Empty(Issues(log, new[] { connection }));
    }

    [Fact]
    public void RecordedFailureStaysVisibleWhileANewRequestIsPending()
    {
        var connection = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.Conflicts, Error(null, "conflicts unavailable"));

        // A retry is pending: the previous failure stays visible until the new
        // request's fresh accepted success clears it.
        TrayRequestStamp retry = log.BeginRequest(DriveA, TrayRequestKind.Conflicts, SessionGeneration);
        Assert.Contains(Issues(log, new[] { connection }), row => row.Detail.Contains("conflicts unavailable"));

        log.ClearFreshSuccess(retry);
        Assert.Empty(Issues(log, new[] { connection }));
    }

    // ── Permission wording comes from the typed code, never the message ────

    [Fact]
    public void PermissionGuidanceComesFromTheTypedCodeNotTheMessage()
    {
        var generic = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Internal,
            Message = "PermissionDenied: looks like a permission problem",
        });
        IReadOnlyList<TrayIssueRow> rows = Issues(new TrayRequestErrorLog(), new[] { generic });
        TrayIssueRow issue = Assert.Single(rows);
        // The generic recorded message stays visible, but no permission
        // category is inferred from its wording.
        Assert.Contains("PermissionDenied: looks like a permission problem", issue.Detail);
        Assert.DoesNotContain("storage access keys", issue.Detail);

        var typed = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.PermissionDenied,
            Message = "denied",
        });
        rows = Issues(new TrayRequestErrorLog(), new[] { typed });
        issue = Assert.Single(rows);
        Assert.Contains("bucket permissions and storage access keys", issue.Detail);
    }

    // ── Empty activity while blocked is never presented as healthy ─────────

    [Fact]
    public void EmptyActivityQueueWhileSyncIsBlockedNeverLooksHealthy()
    {
        string blocked = TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 0, activeCount: 0, syncBlocked: true);
        Assert.NotEqual("Nothing is syncing right now.", blocked);
        Assert.Contains("blocked", blocked);

        Assert.Equal("Nothing is syncing right now.", TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 0, activeCount: 0, syncBlocked: false));

        // Observed counts are always retained.
        Assert.Equal("2 files and folders are transferring.", TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 3, activeCount: 2, syncBlocked: true));
        Assert.Equal("1 file or folder is transferring.", TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 1, activeCount: 1, syncBlocked: true));

        // A failed request is unknown work, never "nothing is syncing".
        Assert.Contains("Couldn't load", TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: true,
            activityCount: 0, activeCount: 0, syncBlocked: false));
    }

    [Fact]
    public void SyncBlockedReflectsObservedProblemsOnly()
    {
        var healthy = Drive(DriveA);
        var log = new TrayRequestErrorLog();
        Assert.False(TrayIssueProjection.IsSyncBlocked(
            healthy, log, SessionGeneration, Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));

        FailedRequest(log, TrayRequestKind.Conflicts, Error(null, "x"));
        Assert.True(TrayIssueProjection.IsSyncBlocked(
            healthy, log, SessionGeneration, Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));

        SuccessfulRequest(log, TrayRequestKind.Conflicts);
        Assert.False(TrayIssueProjection.IsSyncBlocked(
            healthy, log, SessionGeneration, Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));

        Assert.True(TrayIssueProjection.IsSyncBlocked(
            healthy, log, SessionGeneration, new[] { Conflict("notes.txt") }, Array.Empty<ActivityRecord>()));
        Assert.True(TrayIssueProjection.IsSyncBlocked(
            healthy, log, SessionGeneration, Array.Empty<ConflictRecord>(), new[] { FailedTransfer(DriveA, "big.bin") }));
        Assert.True(TrayIssueProjection.IsSyncBlocked(
            Drive(DriveA, state: ConnectionState.WriteSyncPaused), log, SessionGeneration,
            Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));
    }

    // ── Navigation carries only real conflict ids ──────────────────────────

    [Fact]
    public void IssueRowsCarryOnlyRealConflictIds()
    {
        var connection = Drive(DriveA, lastError: new ProtocolError { Code = ProtocolErrorCode.Internal, Message = "boom" });
        var log = new TrayRequestErrorLog();
        FailedRequest(log, TrayRequestKind.History, Error(null, "listing failed"));

        IReadOnlyList<TrayIssueRow> rows = Issues(log, new[] { connection },
            conflicts: new[] { Conflict("notes.txt") },
            activities: new[] { FailedTransfer(DriveA, "big.bin") });

        TrayIssueRow conflictRow = Assert.Single(rows, row => row.ConflictId.HasValue);
        Assert.Equal(TrayIssueKind.File, conflictRow.Kind);
        Assert.Equal(ConflictId, conflictRow.ConflictId);
        Assert.Equal("operations", conflictRow.SectionTag);

        foreach (TrayIssueRow row in rows.Where(row => row != conflictRow))
        {
            Assert.Null(row.ConflictId);
            Assert.Contains(row.SectionTag, new[] { "account", "connections", "operations" });
        }

        // Connection problems land on Connections; listing/transfer problems
        // land on the Operations surface.
        Assert.Contains(rows, row => row.SectionTag == "connections");
        TrayIssueRow transferRow = Assert.Single(rows, row => row.Title.StartsWith("Couldn't sync \"big.bin\"", StringComparison.Ordinal));
        Assert.Equal(TrayIssueKind.File, transferRow.Kind);
        Assert.Contains(rows, row => row.SectionTag == "operations" && row.Detail.Contains("listing failed"));

        // A storage-access problem of a configured drive must never route into
        // the setup (Add Drive) wizard: it is managed on the Connections
        // surface of that existing connection. Sign-in still opens the account
        // surface.
        rows = Issues(new TrayRequestErrorLog(), new[]
        {
            Drive(DriveB, state: ConnectionState.StorageSetupRequired),
            Drive(DriveC, state: ConnectionState.NeedsSignIn),
        });

        TrayIssueRow storageRow = Assert.Single(rows, row => row.ConnectionId == DriveB);
        Assert.Equal("Manage storage", storageRow.ActionText);
        Assert.Equal("connections", storageRow.SectionTag);
        Assert.Null(storageRow.ConflictId);

        TrayIssueRow signInRow = Assert.Single(rows, row => row.ConnectionId == DriveC);
        Assert.Equal("Sign in", signInRow.ActionText);
        Assert.Equal("account", signInRow.SectionTag);
        Assert.Null(signInRow.ConflictId);

        // A typed storage-setup error card routes the same way, whichever
        // request observed it.
        var storageErrors = new TrayRequestErrorLog();
        FailedRequest(storageErrors, TrayRequestKind.History, Error(ProtocolErrorCode.StorageSetupRequired, "storage access keys missing"));
        rows = Issues(storageErrors, new[] { Drive(DriveA) });
        TrayIssueRow storageError = Assert.Single(rows);
        Assert.Equal("Manage storage", storageError.ActionText);
        Assert.Equal("connections", storageError.SectionTag);
        Assert.Null(storageError.ConflictId);
    }

    [Fact]
    public void IssueKindsSeparateConnectionWideAndFileFailures()
    {
        IReadOnlyList<TrayIssueRow> rows = Issues(new TrayRequestErrorLog(), new[]
        {
            Drive(DriveA, state: ConnectionState.Conflict),
            Drive(DriveB, state: ConnectionState.Offline),
        });

        TrayIssueRow conflictSummary = Assert.Single(rows, row => row.ConnectionId == DriveA);
        Assert.Equal(TrayIssueKind.File, conflictSummary.Kind);
        TrayIssueRow offline = Assert.Single(rows, row => row.ConnectionId == DriveB);
        Assert.Equal(TrayIssueKind.Connection, offline.Kind);
    }

    // ── Healthy baseline is unchanged ──────────────────────────────────────

    [Fact]
    public void HealthyConnectionWithEmptyListingsReportsNoSyncIssues()
    {
        IReadOnlyList<TrayIssueRow> rows = Issues(new TrayRequestErrorLog(), new[] { Drive(DriveA) },
            conflicts: new[] { Conflict("notes.txt", ConflictResolution.KeepLocal) });

        Assert.Empty(rows);
    }

    // ── Unstarted-inventory evidence is neither healthy nor a failure ───

    private static readonly ProtocolError UnstartedInventory = new()
    {
        Code = ProtocolErrorCode.Busy,
        Message = TrayIssueProjection.InventoryUnstartedEvidence,
    };

    [Fact]
    public void UnstartedInventoryEvidenceIsNeitherHealthyNorAHardFailure()
    {
        // The legacy-compatible projection: PendingUpload plus the typed Busy
        // inventory-unstarted diagnostic carrying the actual meaning.
        var pending = Drive(DriveA, state: ConnectionState.PendingUpload, lastError: UnstartedInventory);
        var log = new TrayRequestErrorLog();

        // Unknown evidence is not a failure: no issue card at all — in
        // particular never the Offline "can't reach the remote services" one
        // and never a critical "Provider error Busy".
        Assert.False(TrayIssueProjection.IsPendingDiscoveryEvidence(null));
        Assert.True(TrayIssueProjection.IsPendingDiscoveryEvidence(pending));
        Assert.Empty(Issues(log, new[] { pending }));

        // It is not "syncing is blocked" either …
        Assert.False(TrayIssueProjection.IsSyncBlocked(
            pending, log, SessionGeneration, Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));

        // … and the connection row never renders it as a critical
        // "Provider error Busy" card, while a genuine error keeps its text.
        Assert.Null(new TrayConnectionRow(pending).ErrorText);
        Assert.NotNull(new TrayConnectionRow(Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Timeout,
            Message = "slow",
        })).ErrorText);

        // … and the empty queue names the unobserved remote bucket inventory
        // (waiting for the first remote listing), not the local files and not
        // a caught-up drive.
        string text = TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 0, activeCount: 0, syncBlocked: false, discoveryPending: true);
        Assert.NotEqual("Nothing is syncing right now.", text);
        Assert.Contains("remote bucket inventory", text);
        Assert.DoesNotContain("local", text);
    }

    [Fact]
    public void UnstartedInventoryEvidenceIsRecognizedOnAnyStateAndNeverHidesRealFailures()
    {
        var log = new TrayRequestErrorLog();

        // The evidence carries the meaning whatever the primary state. On a
        // blocked state the real blocker keeps precedence — its row shows and
        // the evidence adds no failure card of its own.
        var conflicted = Drive(DriveA, state: ConnectionState.Conflict, lastError: UnstartedInventory);
        Assert.True(TrayIssueProjection.IsPendingDiscoveryEvidence(conflicted));
        TrayIssueRow stateRow = Assert.Single(Issues(log, new[] { conflicted }));
        Assert.Equal(TrayIssueKind.File, stateRow.Kind);
        Assert.DoesNotContain(TrayIssueProjection.InventoryUnstartedEvidence, stateRow.Detail);

        // A real recorded failure that carries the marker as secondary
        // evidence keeps its own code and its card …
        var watched = Drive(DriveA, state: ConnectionState.PendingUpload, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Internal,
            Message = $"watch lost; {TrayIssueProjection.InventoryUnstartedEvidence}",
        });
        Assert.False(TrayIssueProjection.IsPendingDiscoveryEvidence(watched));
        Assert.Contains("Internal", Assert.Single(Issues(log, new[] { watched })).Detail);

        // … and so do genuine Busy and Timeout diagnostics.
        var reconciling = Drive(DriveA, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Busy,
            Message = "synchronization has not been reconciled with the remote yet",
        });
        var timedOut = Drive(DriveA, lastError: new ProtocolError { Code = ProtocolErrorCode.Timeout, Message = "slow" });
        Assert.False(TrayIssueProjection.IsPendingDiscoveryEvidence(reconciling));
        Assert.False(TrayIssueProjection.IsPendingDiscoveryEvidence(timedOut));
        Assert.Single(Issues(log, new[] { reconciling }));
        Assert.Single(Issues(log, new[] { timedOut }));

        // Real sync blockers outrank the discovery text.
        Assert.Contains("blocked", TrayIssueProjection.ActivityStateText(
            featureAvailable: true, responseAccepted: true, requestFailed: false,
            activityCount: 0, activeCount: 0, syncBlocked: true, discoveryPending: true));
    }

    [Fact]
    public void AppendedActionableInstructionsStayVisible()
    {
        var log = new TrayRequestErrorLog();

        // The provider can append an actionable manual-removal instruction to
        // the inventory marker. Only the standalone diagnostic is harmless:
        // the appended instruction is genuine evidence and keeps its card,
        // with just the discovery clause stripped.
        var instructed = Drive(DriveA, state: ConnectionState.PendingUpload, lastError: new ProtocolError
        {
            Code = ProtocolErrorCode.Busy,
            Message = $"{TrayIssueProjection.InventoryUnstartedEvidence}; Delete \"stale.bin\" in the Hub",
        });
        Assert.False(TrayIssueProjection.IsPendingDiscoveryEvidence(instructed));

        TrayIssueRow card = Assert.Single(Issues(log, new[] { instructed }));
        Assert.Contains("Delete \"stale.bin\" in the Hub", card.Detail);
        Assert.DoesNotContain("ordinary inventory", card.Detail);

        // The connection row shows the instruction too — never the hidden
        // whole-message treatment of the standalone case.
        string rowText = new TrayConnectionRow(instructed).ErrorText!;
        Assert.Contains("Delete \"stale.bin\" in the Hub", rowText);
        Assert.DoesNotContain("ordinary inventory", rowText);

        // EvidenceText is the shared display rule: the clause alone leaves
        // nothing to show, the clause plus instruction leaves the instruction.
        Assert.Null(TrayIssueProjection.EvidenceText(UnstartedInventory));
        Assert.Equal("Delete \"stale.bin\" in the Hub",
            TrayIssueProjection.EvidenceText(new ProtocolError
            {
                Code = ProtocolErrorCode.Busy,
                Message = $"{TrayIssueProjection.InventoryUnstartedEvidence}; Delete \"stale.bin\" in the Hub",
            }));
    }

    [Fact]
    public void OfflineWithOnlyDiscoveryEvidenceStillShowsItsBanner()
    {
        var log = new TrayRequestErrorLog();

        // The standalone discovery diagnostic renders no card, so it can
        // never cover the Offline banner: the real blocker keeps precedence.
        var offline = Drive(DriveA, state: ConnectionState.Offline, lastError: UnstartedInventory);
        TrayIssueRow banner = Assert.Single(Issues(log, new[] { offline }));
        Assert.Contains("can't reach", banner.Detail);

        // An actually displayed error card does cover the banner.
        var offlineError = Drive(DriveA, state: ConnectionState.Offline,
            lastError: new ProtocolError { Code = ProtocolErrorCode.Timeout, Message = "slow" });
        TrayIssueRow card = Assert.Single(Issues(log, new[] { offlineError }));
        Assert.Contains("Timeout", card.Detail);
    }

    [Fact]
    public void RequestSlotsGateDuplicateCursorRequestsPerConnectionAndKind()
    {
        var log = new TrayRequestErrorLog();
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));

        TrayRequestStamp first = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        Assert.True(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));

        // The gate is per connection and per request kind: neither another
        // drive's cursor nor another listing blocks.
        Assert.False(log.IsInFlight(DriveB, TrayRequestKind.History, SessionGeneration));
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.Conflicts, SessionGeneration));

        // A superseded request's end may not release the newer one …
        TrayRequestStamp newer = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        log.EndRequest(first);
        Assert.True(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));
        log.EndRequest(newer);
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));

        // … and an older session generation never reports in flight.
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration + 1));
    }

    [Fact]
    public void MarkerInsideAFilenameIsOpaqueText()
    {
        // The provider composes join clauses; a filename may contain the real
        // marker literally. Only a marker the clause owns (the first or the
        // last whole clause) is stripped; this message carries the actual
        // marker inside the quoted filename and nothing else, so it stays
        // verbatim — never misread as a standalone marker.
        string text = $"Could not delete \"a; {TrayIssueProjection.InventoryUnstartedEvidence}; b.txt\" in the Hub";
        Assert.Equal(text, TrayIssueProjection.DisplayEvidence(text));
        Assert.Equal(text, TrayIssueProjection.EvidenceText(new ProtocolError { Code = default, Message = text }));
    }

    [Fact]
    public void ConnectionNoteDrawsBelowTheIssueBannerEvenWithoutASelector()
    {
        // The note lives in the always-visible auto-sized selector row. With a
        // single drive (no selector) it must still draw below the
        // connection-issue banner: a note without a row container of its own
        // fell back to row 0 and drew over the banner.
        XDocument window = XDocument.Load(Path.Combine(
            RepoPaths.RepositoryRoot, "desktop", "HfDrive.Desktop", "TrayWindow.xaml"));
        XElement note = window.Descendants()
            .Single(element => (string?)element.Attribute("AutomationProperties.Name") == "Connection note");
        XElement banner = window.Descendants()
            .Single(element => (string?)element.Attribute("AutomationProperties.AutomationId") == "TrayConnectionIssue");

        // The note's row container is another child of the banner's grid …
        XElement container = note;
        while (container.Parent is { } parent && parent != banner.Parent) container = parent;
        Assert.Same(banner.Parent, container.Parent);
        int bannerRow = int.Parse((string?)banner.Attribute("Grid.Row") ?? "0");
        int noteRow = int.Parse((string?)container.Attribute("Grid.Row") ?? "0");
        Assert.True(noteRow > bannerRow, "the connection note must draw below the issue banner");

        // … and that container is not gated by the selector alone: a single
        // drive (no selector) still shows both note and banner.
        for (XElement? element = note; element is not null && element != banner.Parent; element = element.Parent)
            Assert.DoesNotContain("HasConnectionSelector", (string?)element.Attribute("Visibility") ?? string.Empty);

        // The container carries the layout margin but collapses when neither
        // the selector nor the note shows, so it never reserves empty space
        // between the banner and the tabs.
        Assert.NotNull((string?)container.Attribute("Margin"));
        Assert.Contains("HasConnectionControls", (string?)container.Attribute("Visibility") ?? string.Empty);
    }

    [Fact]
    public void MarkerRemovalPreservesEveryOtherCharacter()
    {
        // The removal is exactly the marker clause plus one adjacent
        // separator — every other character survives, including an empty
        // clause inside an instruction filename.
        Assert.Equal("Delete a; ; b.txt in the Hub",
            TrayIssueProjection.DisplayEvidence($"{TrayIssueProjection.InventoryUnstartedEvidence}; Delete a; ; b.txt in the Hub"));
        Assert.Equal("watch lost",
            TrayIssueProjection.DisplayEvidence($"watch lost; {TrayIssueProjection.InventoryUnstartedEvidence}"));
        Assert.Equal("a; b",
            TrayIssueProjection.DisplayEvidence($"{TrayIssueProjection.InventoryUnstartedEvidence}; a; b"));
        // The marker glued into a longer clause is not the marker clause …
        Assert.Equal($"x; {TrayIssueProjection.InventoryUnstartedEvidence}y",
            TrayIssueProjection.DisplayEvidence($"x; {TrayIssueProjection.InventoryUnstartedEvidence}y"));
        // … and the marker literal inside an instruction filename is opaque
        // path text: only the provider-owned clause is removed, without
        // rescanning the surviving instruction.
        Assert.Equal($"Delete \"a; {TrayIssueProjection.InventoryUnstartedEvidence}; b.txt\" in the Hub",
            TrayIssueProjection.DisplayEvidence(
                $"{TrayIssueProjection.InventoryUnstartedEvidence}; Delete \"a; {TrayIssueProjection.InventoryUnstartedEvidence}; b.txt\" in the Hub"));
        Assert.Equal(string.Empty,
            TrayIssueProjection.DisplayEvidence(TrayIssueProjection.InventoryUnstartedEvidence));
    }

    [Fact]
    public void GenuineErrorWithNoDisplayableTextKeepsItsCardAndGuidance()
    {
        var log = new TrayRequestErrorLog();

        // Only the standalone typed discovery diagnostic is suppressed: a
        // genuine error keeps its card, code and guidance even when its
        // message is empty or carries only the marker clause.
        var silent = Drive(DriveA, state: ConnectionState.PendingUpload,
            lastError: new ProtocolError { Code = ProtocolErrorCode.PermissionDenied, Message = string.Empty });
        TrayIssueRow card = Assert.Single(Issues(log, new[] { silent }));
        Assert.Contains("PermissionDenied", card.Detail);
        Assert.Contains("bucket permissions", card.Detail);

        var markerOnly = Drive(DriveA, state: ConnectionState.PendingUpload,
            lastError: new ProtocolError { Code = ProtocolErrorCode.PermissionDenied, Message = TrayIssueProjection.InventoryUnstartedEvidence });
        TrayIssueRow guided = Assert.Single(Issues(log, new[] { markerOnly }));
        Assert.Contains("bucket permissions", guided.Detail);
    }

    [Fact]
    public void IdenticalTypedErrorsFromEverySourceMergeIntoOneCard()
    {
        var log = new TrayRequestErrorLog();
        string raw = $"the round failed; {TrayIssueProjection.InventoryUnstartedEvidence}";
        FailedRequest(log, TrayRequestKind.History, Error(ProtocolErrorCode.Timeout, raw));
        var connection = Drive(DriveA, state: ConnectionState.PendingUpload,
            lastError: new ProtocolError { Code = ProtocolErrorCode.Timeout, Message = raw });

        // One logical typed error reported by two sources is one card — the
        // group keys on the original typed identity, and the merged detail
        // strips the discovery clause only at format time.
        TrayIssueRow card = Assert.Single(Issues(log, new[] { connection }));
        Assert.Contains("the round failed", card.Detail);
        Assert.DoesNotContain("ordinary inventory", card.Detail);
    }

    [Fact]
    public void GenuineSecondaryErrorsKeepTheirCardAndBlock()
    {
        var log = new TrayRequestErrorLog();

        // A manual action appended beside the caveats is a genuine secondary
        // error: it keeps its card and still blocks.
        var action = Drive(DriveA, state: ConnectionState.PendingUpload,
            lastError: new ProtocolError
            {
                Code = ProtocolErrorCode.Busy,
                Message = $"{TrayIssueProjection.InventoryUnstartedEvidence}; {TrayIssueProjection.CountsEvidence}; Delete \"old.bin\" in the Hub",
            });
        Assert.False(TrayIssueProjection.IsInformationalEvidence(action));
        Assert.Single(Issues(log, new[] { action }));
        Assert.True(TrayIssueProjection.IsSyncBlocked(action, log, SessionGeneration,
            Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));
    }

    [Fact]
    public void CountsCaveatBesideTheInventoryMarkerIsInformationalNotABlocker()
    {
        var log = new TrayRequestErrorLog();

        // Cold resume: the inventory marker plus the unmeasured-counter caveat
        // and zero queued work.
        var cold = Drive(DriveA, state: ConnectionState.PendingUpload,
            lastError: new ProtocolError
            {
                Code = ProtocolErrorCode.Busy,
                Message = $"{TrayIssueProjection.InventoryUnstartedEvidence}; {TrayIssueProjection.CountsEvidence}",
            });

        // The label follows the exact rule and the caveat stays visible on the
        // bound note (the selector reads NoteText) as a plain informational
        // note …
        Assert.Equal("Pending discovery", StatusDisplayText.Get(cold));
        Assert.True(TrayIssueProjection.IsInformationalEvidence(cold));
        string note = new TrayConnectionRow(cold).NoteText!;
        Assert.Contains("Pending discovery", note);
        Assert.Contains("counters", note);
        Assert.DoesNotContain("Provider error", note);
        // … and it is no blocker: no issue card, no sync-blocked claim.
        Assert.Empty(Issues(log, new[] { cold }));
        Assert.False(TrayIssueProjection.IsSyncBlocked(cold, log, SessionGeneration,
            Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>()));
    }

    [Fact]
    public void InvalidatedSlotsRetireInFlightRequests()
    {
        var log = new TrayRequestErrorLog();
        TrayRequestStamp first = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        log.RecordFailure(first, Error(ProtocolErrorCode.PermissionDenied, "denied"));
        TrayRequestStamp stale = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        log.Invalidate(DriveA, TrayRequestKind.History);

        // The recorded failure survives the rotation: only an applied success
        // clears it, so the PermissionDenied card is never erased early.
        TrayIssueRow card = Assert.Single(Issues(log, new[] { Drive(DriveA) }));
        Assert.Contains("denied", card.Detail);

        // The retired response is dead: it may not report in flight, record
        // its failure or take over the fresh load's state.
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));
        Assert.False(log.IsCurrent(stale));
        log.RecordFailure(stale, Error(ProtocolErrorCode.Timeout, "late"));
        Assert.Single(log.FailuresFor(DriveA, SessionGeneration));
    }
}
