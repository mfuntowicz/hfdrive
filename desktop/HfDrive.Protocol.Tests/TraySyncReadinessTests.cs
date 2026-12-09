using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Text;
using HfDrive.Desktop.ViewModels;
using HfDrive.Protocol;
using Xunit;

namespace HfDrive.Protocol.Tests;

/// <summary>
/// Regression tests for the tray's "everything is up to date" readiness and
/// panel-state logic, compiled from the same <c>TraySyncReadiness.cs</c>
/// source the tray ships. These cover the consumer-visible contract: a truly
/// caught-up read-only or multi-device account (including an initialized but
/// quiet drive at its applied baseline) may celebrate, while active/failed
/// work in a non-selected drive, uninspected activity pages, activity failure
/// or staleness, stale status evidence after a failed <c>get_status</c>,
/// missing applied baselines, divergent observed commits, features/accounts
/// and paused/error/dirty states can never celebrate; a poll refreshes paged
/// activity rows without destroying the loaded tail while a terminal first
/// page replaces them; duplicate status revisions never rebuild the surface or
/// clear the selected item; the poll never races the user's Show-more
/// continuation and never waits on the expensive status walk; an explicit
/// refresh is never dropped and never continues past disposal; and the row's
/// progress text shows live send estimates as forward progress only, never as
/// saved/durable bytes.
/// </summary>
public sealed class TraySyncReadinessTests
{
    private static readonly Guid DriveA = Guid.Parse("11111111-1111-4111-8111-111111111111");
    private static readonly Guid DriveB = Guid.Parse("22222222-2222-4222-8222-222222222222");
    private static readonly Guid Baseline = Guid.Parse("aaaaaaa0-0000-4000-8000-000000000001");
    private static readonly Guid BaselineB = Guid.Parse("aaaaaaa0-0000-4000-8000-000000000002");

    private const long SessionGeneration = 7;

    /// <summary>Builds one connection status; nullable commit fields are the real DTO fields.</summary>
    private static ConnectionStatus Drive(
        Guid connectionId,
        Guid? observed,
        Guid? applied,
        Guid? published,
        ConnectionMode mode = ConnectionMode.Writable,
        CapabilityState capability = CapabilityState.Writable,
        ConnectionState state = ConnectionState.UpToDate,
        int pending = 0,
        int dirty = 0,
        int conflicts = 0,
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
            Mode = mode,
            Capability = capability,
            State = state,
            Pin = PinState.Unpinned,
            Hydration = HydrationState.Full,
            ObservedCommit = observed,
            AppliedCommit = applied,
            PublishedCommit = published,
            PendingFiles = pending,
            DirtyFiles = dirty,
            ConflictFiles = conflicts,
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

    /// <summary>A fully up-to-date writable drive that published its own baseline.</summary>
    private static ConnectionStatus CaughtUpDrive(Guid connectionId) =>
        Drive(connectionId, Baseline, Baseline, Baseline);

    /// <summary>Evidence bag whose probes are recorded as accepted <c>list_activity</c> outcomes.</summary>
    private static TraySyncEvidence Evidence(
        TrayActivityProbe[] probes,
        bool featureAvailable = true,
        bool sessionMatches = true,
        bool acceptedStatus = true,
        bool statusEvidence = true,
        AuthenticationState account = AuthenticationState.SignedIn)
    {
        var evidence = new TraySyncEvidence
        {
            HasAcceptedStatus = acceptedStatus,
            StatusEvidenceAvailable = statusEvidence,
            AccountState = account,
            SessionGeneration = SessionGeneration,
            SessionMatches = sessionMatches,
            ActivityFeatureAvailable = featureAvailable,
        };
        foreach (TrayActivityProbe probe in probes)
        {
            evidence.SetActivityProbe(probe);
        }
        return evidence;
    }

    private static TrayActivityProbe Idle(Guid connectionId, long generation = SessionGeneration) =>
        new(connectionId, generation, hasItems: false, hasMore: false);

    private static TrayActivityProbe Work(Guid connectionId, long generation = SessionGeneration) =>
        new(connectionId, generation, hasItems: true, hasMore: false);

    private static TrayActivityProbe MorePages(Guid connectionId, long generation = SessionGeneration) =>
        new(connectionId, generation, hasItems: false, hasMore: true);

    // ── The celebration is allowed for genuinely caught-up accounts ──────

    [Fact]
    public void ReadOnlyDriveMayCelebrate()
    {
        // A read-only drive never publishes; PublishedCommit stays null.
        var connection = Drive(DriveA, Baseline, Baseline, published: null,
            mode: ConnectionMode.ReadOnly, capability: CapabilityState.ReadOnly);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { Idle(DriveA) }));

        Assert.True(result.Ready);
        Assert.Equal(TrayReadinessFailure.None, result.Failure);
        Assert.True(TraySyncReadiness.IsAllSynced(new[] { connection }, Evidence(new[] { Idle(DriveA) })));
    }

    [Fact]
    public void RemoteDeviceCommitMayCelebrateWithoutLocalPublication()
    {
        // Fully caught up with another device's commit: this device never
        // published it, so PublishedCommit is null while observed == applied.
        var connection = Drive(DriveA, Baseline, Baseline, published: null);

        Assert.True(TraySyncReadiness.Evaluate(new[] { connection }, Evidence(new[] { Idle(DriveA) })).Ready);
    }

    [Fact]
    public void OlderPublishedCommitDoesNotBlock()
    {
        var connection = Drive(DriveA, Baseline, Baseline, BaselineB);

        Assert.True(TraySyncReadiness.Evaluate(new[] { connection }, Evidence(new[] { Idle(DriveA) })).Ready);
    }

    [Fact]
    public void MultipleDrivesWithIdleProbesCelebrate()
    {
        var driveA = CaughtUpDrive(DriveA);
        var driveB = Drive(DriveB, BaselineB, BaselineB, published: null,
            mode: ConnectionMode.ReadOnly, capability: CapabilityState.ReadOnly);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { driveA, driveB }, Evidence(new[] { Idle(DriveA), Idle(DriveB) }));

        Assert.True(result.Ready);
    }

    // ── Active or failed work in a non-selected drive blocks ─────────────

    [Fact]
    public void ActiveWorkInAnyDriveBlocksEvenWhenThatDriveIsNotSelected()
    {
        var driveA = CaughtUpDrive(DriveA);
        var driveB = Drive(DriveB, BaselineB, BaselineB, BaselineB);

        // Readiness is evaluated per configured connection and knows nothing
        // about the displayed selection: drive B's active work blocks the
        // celebration regardless of which connection the activity list pages.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { driveA, driveB }, Evidence(new[] { Idle(DriveA), Work(DriveB) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.WorkRecorded, result.Failure);
        Assert.Equal(DriveB, result.ConnectionId);
    }

    [Fact]
    public void FailedWorkRecordBlocks()
    {
        // A single non-empty record (the failed row the provider retains) is
        // unfinished/failed work: an empty probe page is the only idle proof.
        var connection = CaughtUpDrive(DriveA);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { Work(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.WorkRecorded, result.Failure);
    }

    // ── Uninspected pages are never idle ─────────────────────────────────

    [Fact]
    public void ContinuationCursorBlocksEvenOnEmptyFirstPage()
    {
        var connection = CaughtUpDrive(DriveA);

        // A bounded probe that returned no record but a continuation cursor has
        // uninspected pages; that is unproven, not idle.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { MorePages(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.WorkRecorded, result.Failure);
    }

    [Fact]
    public void OnlyAFullEmptyProbeProvesIdle()
    {
        Assert.True(TraySyncReadiness.IsIdleProbe(Idle(DriveA)));
        Assert.False(TraySyncReadiness.IsIdleProbe(Work(DriveA)));
        Assert.False(TraySyncReadiness.IsIdleProbe(MorePages(DriveA)));
    }

    // ── Activity failure, staleness and missing evidence block ───────────

    [Fact]
    public void MissingActivityEvidenceBlocks()
    {
        var driveA = CaughtUpDrive(DriveA);
        var driveB = Drive(DriveB, BaselineB, BaselineB, BaselineB);

        // Drive B has no probe at all (its query failed, or it was never
        // asked): unknown is never idle.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { driveA, driveB }, Evidence(new[] { Idle(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.ActivityUnknown, result.Failure);
        Assert.Equal(DriveB, result.ConnectionId);
    }

    [Fact]
    public void ActivityFailureDropsEvidenceAndBlocks()
    {
        var connection = CaughtUpDrive(DriveA);

        // A cancelled/never-issued probe leaves no evidence: unknown is never idle.
        TrayReadinessResult unknown = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(Array.Empty<TrayActivityProbe>()));
        Assert.False(unknown.Ready);
        Assert.Equal(TrayReadinessFailure.ActivityUnknown, unknown.Failure);

        // A failed probe is an explicit failure, never stale success.
        TrayReadinessResult failed = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { TrayActivityProbe.FailedProbe(DriveA, SessionGeneration) }));
        Assert.False(failed.Ready);
        Assert.Equal(TrayReadinessFailure.ActivityFailed, failed.Failure);
    }

    [Fact]
    public void StaleSessionEvidenceBlocks()
    {
        var connection = CaughtUpDrive(DriveA);

        // A probe from a previous provider session is stale success and must
        // never be reused.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA) }, sessionMatches: false));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.SessionChanged, result.Failure);
    }

    [Fact]
    public void ProbeFromAnotherSessionGenerationBlocks()
    {
        var connection = CaughtUpDrive(DriveA);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA, generation: SessionGeneration + 1) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.ActivityStale, result.Failure);
    }

    [Fact]
    public void MissingFeatureBlocks()
    {
        var connection = CaughtUpDrive(DriveA);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA) }, featureAvailable: false));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.FeatureUnavailable, result.Failure);
    }

    [Fact]
    public void MissingAccountOrStatusBlocks()
    {
        var connection = CaughtUpDrive(DriveA);

        TrayReadinessResult signedOut = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA) }, account: AuthenticationState.SignedOut));
        Assert.False(signedOut.Ready);
        Assert.Equal(TrayReadinessFailure.AccountNotSignedIn, signedOut.Failure);

        TrayReadinessResult needsSignIn = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA) }, account: AuthenticationState.NeedsSignIn));
        Assert.False(needsSignIn.Ready);
        Assert.Equal(TrayReadinessFailure.AccountNotSignedIn, needsSignIn.Failure);

        TrayReadinessResult noStatus = TraySyncReadiness.Evaluate(
            new[] { connection },
            Evidence(new[] { Idle(DriveA) }, acceptedStatus: false));
        Assert.False(noStatus.Ready);
        Assert.Equal(TrayReadinessFailure.StatusUnavailable, noStatus.Failure);

        TrayReadinessResult noConnections = TraySyncReadiness.Evaluate(
            Array.Empty<ConnectionStatus>(), Evidence(new[] { Idle(DriveA) }));
        Assert.False(noConnections.Ready);
        Assert.Equal(TrayReadinessFailure.NoConnections, noConnections.Failure);
    }

    // ── Missing baseline and unhealthy connection states block ───────────

    [Fact]
    public void MissingBaselineBlocks()
    {
        // Reconciliation needs an applied commit to be reconciled at: without
        // one there is no baseline, however much has been observed.
        var noBaseline = Drive(DriveA, observed: null, applied: null, published: null);
        Assert.Equal(TrayReadinessFailure.MissingBaseline,
            TraySyncReadiness.Evaluate(new[] { noBaseline }, Evidence(new[] { Idle(DriveA) })).Failure);

        var noApplied = Drive(DriveA, observed: Baseline, applied: null, published: null);
        Assert.Equal(TrayReadinessFailure.MissingBaseline,
            TraySyncReadiness.Evaluate(new[] { noApplied }, Evidence(new[] { Idle(DriveA) })).Failure);
    }

    [Fact]
    public void QuietInitializedDriveMayCelebrate()
    {
        // An initialized-but-quiet connection — an applied commit and no
        // observed commit yet — is reconciled at its applied commit, exactly
        // the provider's baseline_reconciled semantics.
        var quiet = Drive(DriveA, observed: null, applied: Baseline, published: null);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { quiet }, Evidence(new[] { Idle(DriveA) }));
        Assert.True(result.Ready);
        Assert.Equal(TrayReadinessFailure.None, result.Failure);

        // The healthy status and the idle probe are still required.
        Assert.Equal(TrayReadinessFailure.ActivityUnknown,
            TraySyncReadiness.Evaluate(new[] { quiet }, Evidence(Array.Empty<TrayActivityProbe>())).Failure);
        Assert.Equal(TrayReadinessFailure.WorkRecorded,
            TraySyncReadiness.Evaluate(new[] { quiet }, Evidence(new[] { Work(DriveA) })).Failure);

        var unhealthy = Drive(DriveA, observed: null, applied: Baseline, published: null,
            state: ConnectionState.PendingUpload);
        Assert.Equal(TrayReadinessFailure.NotUpToDate,
            TraySyncReadiness.Evaluate(new[] { unhealthy }, Evidence(new[] { Idle(DriveA) })).Failure);
    }

    [Fact]
    public void UnappliedObservedCommitBlocks()
    {
        // A divergent observed commit is never reconciled: whether the applied
        // baseline is older or newer than the observed one, the mismatch blocks
        // the celebration with the connection named.
        var unappliedObserved = Drive(DriveA, Baseline, BaselineB, Baseline);
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { unappliedObserved }, Evidence(new[] { Idle(DriveA) }));
        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.NotUpToDate, result.Failure);
        Assert.Equal(DriveA, result.ConnectionId);

        var newerObserved = Drive(DriveA, BaselineB, Baseline, Baseline);
        result = TraySyncReadiness.Evaluate(new[] { newerObserved }, Evidence(new[] { Idle(DriveA) }));
        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.NotUpToDate, result.Failure);
        Assert.Equal(DriveA, result.ConnectionId);
    }

    [Theory]
    [InlineData(ConnectionState.PendingUpload)]
    [InlineData(ConnectionState.Uploading)]
    [InlineData(ConnectionState.PublishingChanges)]
    [InlineData(ConnectionState.Downloading)]
    [InlineData(ConnectionState.Offline)]
    [InlineData(ConnectionState.NeedsSignIn)]
    [InlineData(ConnectionState.StorageSetupRequired)]
    [InlineData(ConnectionState.PermissionDenied)]
    [InlineData(ConnectionState.Conflict)]
    [InlineData(ConnectionState.DiskFull)]
    [InlineData(ConnectionState.WriteSyncPaused)]
    public void PausedOrErroredStateBlocks(ConnectionState state)
    {
        var connection = Drive(DriveA, Baseline, Baseline, Baseline, state: state);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { Idle(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.NotUpToDate, result.Failure);
    }

    [Fact]
    public void UnhealthyCapabilityBlocks()
    {
        var paused = Drive(DriveA, Baseline, Baseline, Baseline,
            capability: CapabilityState.WriteSyncPaused, state: ConnectionState.WriteSyncPaused);
        Assert.Equal(TrayReadinessFailure.NotUpToDate,
            TraySyncReadiness.Evaluate(new[] { paused }, Evidence(new[] { Idle(DriveA) })).Failure);

        var setupRequired = Drive(DriveA, Baseline, Baseline, Baseline,
            capability: CapabilityState.StorageSetupRequired, state: ConnectionState.StorageSetupRequired);
        Assert.Equal(TrayReadinessFailure.NotUpToDate,
            TraySyncReadiness.Evaluate(new[] { setupRequired }, Evidence(new[] { Idle(DriveA) })).Failure);
    }

    [Fact]
    public void ConnectionErrorBlocks()
    {
        var connection = Drive(DriveA, Baseline, Baseline, Baseline,
            lastError: new ProtocolError { Code = ProtocolErrorCode.PermissionDenied, Message = "denied" });

        Assert.Equal(TrayReadinessFailure.NotUpToDate,
            TraySyncReadiness.Evaluate(new[] { connection }, Evidence(new[] { Idle(DriveA) })).Failure);
    }

    [Theory]
    [InlineData(3, 0, 0)]
    [InlineData(0, 2, 0)]
    [InlineData(0, 0, 1)]
    public void PendingDirtyOrConflictCountsBlock(int pending, int dirty, int conflicts)
    {
        var connection = Drive(DriveA, Baseline, Baseline, Baseline,
            pending: pending, dirty: dirty, conflicts: conflicts);

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { Idle(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.UnfinishedWork, result.Failure);
    }

    [Fact]
    public void EvidenceForAnUnknownConnectionNeverSatisfiesAnotherDrive()
    {
        var connection = CaughtUpDrive(DriveA);

        // Evidence recorded for a connection that is no longer configured does
        // not satisfy the configured connection's probe requirement.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { connection }, Evidence(new[] { Idle(DriveB) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.ActivityUnknown, result.Failure);
        Assert.Equal(DriveA, result.ConnectionId);
    }

    [Fact]
    public void UnstartedInventoryEvidenceNeverCelebrates()
    {
        // The legacy-compatible projection: PendingUpload plus the typed Busy
        // inventory-unstarted diagnostic carrying the meaning. Unknown remote
        // inventory is neither healthy nor a failure: with an applied baseline
        // and idle evidence the celebration still stays withheld.
        var pending = Drive(DriveA, Baseline, Baseline, Baseline,
            state: ConnectionState.PendingUpload,
            lastError: new ProtocolError
            {
                Code = ProtocolErrorCode.Busy,
                Message = TrayIssueProjection.InventoryUnstartedEvidence,
            });

        TrayReadinessResult result = TraySyncReadiness.Evaluate(
            new[] { pending }, Evidence(new[] { Idle(DriveA) }));

        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.NotUpToDate, result.Failure);
        Assert.Equal(DriveA, result.ConnectionId);
    }

    // ── Paged activity rows survive polling refreshes ───────────────────

    private static readonly Guid ActA = Guid.Parse("0a000000-0000-4000-8000-000000000001");
    private static readonly Guid ActB = Guid.Parse("0a000000-0000-4000-8000-000000000002");
    private static readonly Guid ActC = Guid.Parse("0a000000-0000-4000-8000-000000000003");
    private static readonly Guid ActD = Guid.Parse("0a000000-0000-4000-8000-000000000004");
    private static readonly Guid ActE = Guid.Parse("0a000000-0000-4000-8000-000000000005");
    private static readonly Guid ActF = Guid.Parse("0a000000-0000-4000-8000-000000000006");
    private static readonly Guid ActG = Guid.Parse("0a000000-0000-4000-8000-000000000007");
    private static readonly Guid ActH = Guid.Parse("0a000000-0000-4000-8000-000000000008");
    private static readonly Guid ConfF = Guid.Parse("0c000000-0000-4000-8000-000000000006");
    private static readonly Guid ConfG = Guid.Parse("0c000000-0000-4000-8000-000000000007");

    /// <summary>Records with sequential real filenames ("f000.jpg", …).</summary>
    private static ActivityRecord[] Named(int from, int count) =>
        Enumerable.Range(from, count)
            .Select(i => Activity(Guid.Parse($"0a000000-0000-4000-8000-{i + 100000000000:D12}"), $"f{i:D3}.jpg"))
            .ToArray();

    /// <summary>Row shape mirroring the tray's immutable activity row.</summary>
    private sealed record ActivityRow(ActivityRecord Record);

    private static ActivityRecord Activity(Guid activityId, ulong completed) => new()
    {
        ActivityId = activityId,
        ConnectionId = DriveA,
        ItemName = "photos/cat.jpg",
        Direction = ActivityDirection.Upload,
        Phase = ActivityPhase.Uploading,
        BytesCompleted = completed,
        BytesTotal = 100,
        StartedAt = "2026-01-01T00:00:00Z",
    };

    /// <summary>An activity row with its real filename, for row assertions.</summary>
    private static ActivityRecord Activity(Guid activityId, string itemName, ulong completed = 0, Guid? connectionId = null) => new()
    {
        ActivityId = activityId,
        ConnectionId = connectionId ?? DriveA,
        ItemName = itemName,
        Direction = ActivityDirection.Upload,
        Phase = ActivityPhase.Uploading,
        BytesCompleted = completed,
        BytesTotal = 100,
        StartedAt = "2026-01-01T00:00:00Z",
    };

    private static readonly Guid ConfA = Guid.Parse("0c000000-0000-4000-8000-000000000001");
    private static readonly Guid ConfB = Guid.Parse("0c000000-0000-4000-8000-000000000002");
    private static readonly Guid ConfC = Guid.Parse("0c000000-0000-4000-8000-000000000003");
    private static readonly Guid ConfD = Guid.Parse("0c000000-0000-4000-8000-000000000004");
    private static readonly Guid ConfE = Guid.Parse("0c000000-0000-4000-8000-000000000005");

    /// <summary>An unresolved conflict over the named file, with a distinct
    /// item id when the caller supplies one.</summary>
    private static ConflictRecord Conflict(Guid conflictId, string fileName, Guid? itemId = null) => new()
    {
        ConflictId = conflictId,
        ItemId = itemId ?? conflictId,
        Kind = ConflictKind.Content,
        OriginalNames = new[] { fileName },
        DetectedAt = "2026-01-01T00:00:00Z",
        ResolutionState = ConflictResolution.Unresolved,
    };

    /// <summary>The conflict issue rows the tray shows, each with its Resolve action.</summary>
    private static IReadOnlyList<TrayIssueRow> ConflictRows(IReadOnlyList<ConflictRecord> records) =>
        TrayIssueProjection.Build(
            Array.Empty<ConnectionStatus>(), new TrayRequestErrorLog(), SessionGeneration,
            records, Array.Empty<ActivityRecord>(), selectedConnectionId: DriveA)
        .Where(row => row.ActionText == "Resolve")
        .ToList();

    /// <summary>The exact first-page application the tray runs on the feed.</summary>
    private static void ApplyFirstPage(TrayActivityFeed feed, List<ActivityRow> rows, string? nextCursor, bool replace, params ActivityRecord[] page) =>
        feed.ApplyFirstPage(rows, row => row.Record, record => new ActivityRow(record), page, nextCursor, replace);

    /// <summary>The exact continuation application the tray runs on the feed.</summary>
    private static void ApplyContinuation(TrayActivityFeed feed, List<ActivityRow> rows, string? nextCursor, params ActivityRecord[] page) =>
        feed.ApplyContinuationPage(rows, row => row.Record, record => new ActivityRow(record), page, nextCursor);

    /// <summary>The feed of a user who loaded page one and then page two (Show more).</summary>
    private static TrayActivityFeed PagedFeed(List<ActivityRow> rows)
    {
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, "page-2", replace: true, Activity(ActA, 0), Activity(ActB, 0));
        ApplyContinuation(feed, rows, "page-3", Activity(ActC, 0), Activity(ActD, 0));
        return feed;
    }

    [Fact]
    public void PollingAfterPagingAdvancesFirstRowProgressAndKeepsTheTail()
    {
        // Page one loaded A and B; the user then loaded page two (C, D).
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        ActivityRow[] loaded = rows.ToArray();

        // The next poll reobserves the first page with A's byte progress
        // advanced. The rows are immutable, so the reobserved row must be
        // replaced for the progress to show, while the loaded tail stays.
        ApplyFirstPage(feed, rows, "page-2", replace: false, Activity(ActA, 50), Activity(ActB, 0));

        Assert.Equal(new[] { ActA, ActB, ActC, ActD }, rows.Select(row => row.Record.ActivityId));
        Assert.NotSame(loaded[0], rows[0]);
        Assert.Equal(50ul, rows[0].Record.BytesCompleted);
        Assert.Same(loaded[1], rows[1]);
        Assert.Same(loaded[2], rows[2]);
        Assert.Same(loaded[3], rows[3]);
        // The tail's continuation cursor still points past everything loaded.
        Assert.Equal("page-3", feed.Cursor);
        Assert.True(feed.PagedBeyondFirst);
    }

    [Fact]
    public void ReobservedTailRowIsRefreshedWithoutDuplicateRows()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        ActivityRow[] loaded = rows.ToArray();

        // A new record arrived, C rose into the first page with progress and A
        // advanced: C's fresh row replaces the tail's stale copy instead of
        // appearing a second time.
        ApplyFirstPage(feed, rows, "page-2", replace: false,
            Activity(ActE, 0), Activity(ActC, 50), Activity(ActA, 20));

        Assert.Equal(new[] { ActE, ActC, ActA, ActB, ActD }, rows.Select(row => row.Record.ActivityId));
        ActivityRow refreshedC = Assert.Single(rows, row => row.Record.ActivityId == ActC);
        Assert.Equal(50ul, refreshedC.Record.BytesCompleted);
        Assert.Same(loaded[3], rows[4]);
    }

    [Fact]
    public void ASingleFirstPageNeverDropsAlreadyLoadedRows()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        ActivityRow[] loaded = rows.ToArray();

        // One incomplete first page (a continuation cursor follows) is an
        // incomplete listing of what the user already paged: a record that left
        // it (completed, or pushed deeper) is never inferred as deleted.
        ApplyFirstPage(feed, rows, "page-2", replace: false, Activity(ActB, 0));

        Assert.Equal(new[] { ActB, ActA, ActC, ActD }, rows.Select(row => row.Record.ActivityId));
        Assert.Same(loaded[1], rows[0]);
        Assert.Same(loaded[0], rows[1]);
        Assert.Same(loaded[2], rows[2]);
        Assert.Same(loaded[3], rows[3]);
    }

    [Fact]
    public void RepeatedFirstPageRefreshKeepsEveryRowInstance()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        ApplyFirstPage(feed, rows, "page-2", replace: false, Activity(ActA, 50), Activity(ActB, 0));
        ActivityRow[] loaded = rows.ToArray();

        // A poll that observes exactly what is already displayed churns
        // nothing: no immutable row is replaced and the tail is untouched.
        ApplyFirstPage(feed, rows, "page-2", replace: false, Activity(ActA, 50), Activity(ActB, 0));

        Assert.Equal(new[] { ActA, ActB, ActC, ActD }, rows.Select(row => row.Record.ActivityId));
        for (int index = 0; index < rows.Count; index++)
            Assert.Same(loaded[index], rows[index]);
    }

    [Fact]
    public void EmptyTerminalFirstPageReplacesRowsAndResetsPaging()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        Assert.True(feed.HasMore);

        // A terminal first page with no records is the complete listing: the
        // feed is empty now. The rows loaded earlier (completed files among
        // them) must not linger as if they were still active.
        ApplyFirstPage(feed, rows, nextCursor: null, replace: false);

        Assert.Empty(rows);
        Assert.Null(feed.Cursor);
        Assert.False(feed.HasMore);
        Assert.False(feed.PagedBeyondFirst);
    }

    [Fact]
    public void TerminalFirstPageReplacesRowsWithTheCompleteListing()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);

        // A terminal page is complete even with records on it: rows it did not
        // reobserve are gone from the listing and the cursor/paging state
        // restarts from the head.
        ApplyFirstPage(feed, rows, nextCursor: null, replace: false, Activity(ActB, 20));

        Assert.Equal(new[] { ActB }, rows.Select(row => row.Record.ActivityId));
        Assert.Null(feed.Cursor);
        Assert.False(feed.HasMore);
        Assert.False(feed.PagedBeyondFirst);
    }

    // ── Fresh get_status replaces stale projected state ─────────────────

    private static GetStatusResult Status(ulong sequence, params ConnectionStatus[] connections) => new()
    {
        EventSequence = sequence,
        Account = new AccountStatus { State = AuthenticationState.SignedIn },
        Connections = connections,
    };

    /// <summary>
    /// The exact application the tray's shared fresh-status path performs for
    /// visible polling (<c>PollAsync</c>) and explicit refresh
    /// (<c>RefreshAsync</c>): both issue <c>get_status</c> and apply the
    /// observed result through the same generation/sequence-checked status
    /// application the live <c>status_changed</c> stream uses.
    /// </summary>
    private static bool ApplyFreshStatus(TrayStatusLedger ledger, GetStatusResult result) =>
        ledger.TryApply(TrayStatusLedger.FromGetStatus(result));

    /// <summary>The stale projection the bug left on screen: Offline/Timeout.</summary>
    private static ConnectionStatus StaleOfflineDrive() => Drive(
        DriveA, Baseline, Baseline, Baseline,
        state: ConnectionState.Offline, pending: 3,
        lastError: new ProtocolError { Code = ProtocolErrorCode.Timeout, Message = "The request timed out." });

    private static ConnectionStatus HealthyDrive() => Drive(DriveA, Baseline, Baseline, Baseline);

    /// <summary>The connection row the tray shows for the selected drive.</summary>
    private static TrayConnectionRow SelectedRow(TrayStatusLedger ledger) => new(ledger.Records[DriveA]);

    /// <summary>The connection cards the tray's issue surface shows.</summary>
    private static IReadOnlyList<TrayIssueRow> ConnectionIssues(TrayStatusLedger ledger) =>
        TrayIssueProjection.Build(
            ledger.Records.Values.OrderBy(c => c.RootPath, StringComparer.OrdinalIgnoreCase).ToList(),
            new TrayRequestErrorLog(), SessionGeneration,
            Array.Empty<ConflictRecord>(), Array.Empty<ActivityRecord>(),
            selectedConnectionId: DriveA)
        .Where(row => row.Kind == TrayIssueKind.Connection)
        .ToList();

    [Fact]
    public void FreshStatusReplacesStaleOfflineTimeoutOnPollAndRefresh()
    {
        // The stale projection: Offline with a recorded Timeout and pending
        // work, visible on the selected row and on the issue surface.
        var polled = new TrayStatusLedger();
        Assert.True(ApplyFreshStatus(polled, Status(1, StaleOfflineDrive())));
        Assert.Equal("Provider error Timeout: The request timed out.", SelectedRow(polled).ErrorText);
        Assert.Equal("3 pending · 0 local changes · 0 conflicts", SelectedRow(polled).DetailText);
        TrayIssueRow staleIssue = Assert.Single(ConnectionIssues(polled));
        Assert.Equal(DriveA, staleIssue.ConnectionId);

        // PollAsync's fresh-status pass observes the healthy drive …
        Assert.True(ApplyFreshStatus(polled, Status(2, HealthyDrive())));

        // … and explicit Refresh runs the same shared path from the same
        // stale start, so both entry points are pinned.
        var refreshed = new TrayStatusLedger();
        Assert.True(ApplyFreshStatus(refreshed, Status(1, StaleOfflineDrive())));
        Assert.True(ApplyFreshStatus(refreshed, Status(2, HealthyDrive())));

        foreach (TrayStatusLedger applied in new[] { polled, refreshed })
        {
            // Selected row and connection issue follow the observed status.
            Assert.Null(SelectedRow(applied).ErrorText);
            Assert.Equal("0 pending · 0 local changes · 0 conflicts", SelectedRow(applied).DetailText);
            Assert.Empty(ConnectionIssues(applied));
        }
    }

    [Fact]
    public void SupersededGetStatusNeverRollsTheSurfaceBack()
    {
        var ledger = new TrayStatusLedger();
        Assert.True(ApplyFreshStatus(ledger, Status(1, StaleOfflineDrive())));
        Assert.True(ApplyFreshStatus(ledger, Status(2, HealthyDrive())));

        // A delayed answer to an older get_status is superseded evidence: the
        // sequence-checked application rejects it and nothing rolls back.
        Assert.False(ApplyFreshStatus(ledger, Status(1, StaleOfflineDrive())));
        Assert.Null(SelectedRow(ledger).ErrorText);
        Assert.Empty(ConnectionIssues(ledger));
    }

    [Fact]
    public void DuplicateStatusRevisionsAreIgnored()
    {
        var ledger = new TrayStatusLedger();
        Assert.True(ApplyFreshStatus(ledger, Status(1, HealthyDrive())));

        // The already-applied sequence arriving again (a get_status answer at
        // the sequence the live stream already delivered) is a duplicate: it
        // must change nothing, or every application would rebuild the surface
        // and reload the selector's paged activity/history with no new
        // observation behind it.
        Assert.False(ApplyFreshStatus(ledger, Status(1, StaleOfflineDrive())));
        Assert.Equal(1UL, ledger.Sequence);
        Assert.Null(SelectedRow(ledger).ErrorText);
        Assert.Empty(ConnectionIssues(ledger));

        // A genuinely newer revision still applies.
        Assert.True(ApplyFreshStatus(ledger, Status(2, StaleOfflineDrive())));
        Assert.NotNull(SelectedRow(ledger).ErrorText);
    }

    // ── Connection rows reconcile in place (selection survives) ─────────

    [Fact]
    public void ConnectionRowsUpdateInPlaceAndNeverClearTheSelectedItem()
    {
        var rows = new ObservableCollection<TrayConnectionRow>();
        var actions = new List<NotifyCollectionChangedAction>();
        ((INotifyCollectionChanged)rows).CollectionChanged += (_, args) => actions.Add(args.Action);

        TrayConnectionRows.Reconcile(rows, new[] { HealthyDrive(), Drive(DriveB, BaselineB, BaselineB, BaselineB) });
        Assert.Equal(2, rows.Count);
        Assert.Equal(new[] { NotifyCollectionChangedAction.Add, NotifyCollectionChangedAction.Add }, actions);
        TrayConnectionRow selected = rows[0];
        TrayConnectionRow other = rows[1];
        var changed = new List<string?>();
        selected.PropertyChanged += (_, args) => changed.Add(args.PropertyName);

        // A fresher record for the same connection updates the row in place:
        // the instance the selector holds is never swapped out, so no
        // selection reload (and no loss of paged activity/history) happens.
        ConnectionStatus stale = StaleOfflineDrive();
        TrayConnectionRows.Reconcile(rows, new[] { stale, other.Status });
        Assert.Same(selected, rows[0]);
        Assert.Same(other, rows[1]);
        Assert.Equal("3 pending · 0 local changes · 0 conflicts", selected.DetailText);
        Assert.Contains(nameof(TrayConnectionRow.DetailText), changed);
        Assert.Contains(nameof(TrayConnectionRow.ErrorText), changed);
        Assert.Equal(new[] { NotifyCollectionChangedAction.Add, NotifyCollectionChangedAction.Add }, actions);

        // A duplicate revision (the same observed records again) churns nothing.
        changed.Clear();
        TrayConnectionRows.Reconcile(rows, new[] { stale, other.Status });
        Assert.Empty(changed);

        // A removed connection removes only its row; the selected one stays.
        TrayConnectionRows.Reconcile(rows, new[] { stale });
        Assert.Same(selected, Assert.Single(rows));
    }

    // ── A status outage stops the celebration, recovery is conservative ─

    private static TraySyncEvidence Snapshot(TraySyncEvidenceBook book, TrayStatusLedger ledger) =>
        book.Snapshot(
            hasAcceptedStatus: ledger.HasStatus,
            accountState: ledger.Account?.State ?? AuthenticationState.SignedOut,
            sessionGeneration: SessionGeneration,
            sessionMatches: true,
            activityFeatureAvailable: true);

    [Fact]
    public void AFailedStatusCollectionStopsCelebrationWhileRowsStayVisible()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyFreshStatus(ledger, Status(1, HealthyDrive())));
        book.RecordStatusApplied();
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);

        // The next get_status attempt fails. The last observed rows are kept
        // for display …
        book.RecordStatusCollectionFailed();
        Assert.Equal(ConnectionState.UpToDate, ledger.Records[DriveA].State);
        Assert.Equal(0, ledger.Records[DriveA].PendingFiles);

        // … but they are no longer provably current: stale/unavailable status
        // never celebrates, however healthy the retained rows and probes look.
        TrayReadinessResult result = TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger));
        Assert.False(result.Ready);
        Assert.Equal(TrayReadinessFailure.StatusStale, result.Failure);
    }

    [Fact]
    public void RecoveryNeverCelebratesIdleProbesPredatingTheStatusChange()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyFreshStatus(ledger, Status(1, HealthyDrive())));
        book.RecordStatusApplied();
        book.RecordStatusCollectionFailed();

        // During the outage the drive still answered an idle probe …
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // … but recovery's fresh status discards every probe predating it: the
        // celebration must not animate from stale idle evidence.
        Assert.True(ApplyFreshStatus(ledger, Status(2, HealthyDrive())));
        book.RecordStatusApplied();
        Assert.Equal(TrayReadinessFailure.ActivityUnknown,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // Only probe evidence observed after the recovery may celebrate again.
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);
    }

    [Fact]
    public void OlderWalkCannotRestoreFreshnessANewerWalkWithdrew()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        ConnectionStatus healthy = HealthyDrive();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, healthy)));
        Assert.True(book.StatusEvidenceAvailable);

        long older = book.BeginStatusWalk();
        long newer = book.BeginStatusWalk();
        // The newer walk's collection breaks and withdraws the evidence …
        book.RecordWalkFailed(newer);
        Assert.False(book.StatusEvidenceAvailable);

        // … the older walk's reply is a same-sequence full snapshot that
        // confirms the retained rows: the rows confirm, but the freshness the
        // newer walk withdrew can never come back from the older walk — the
        // settlement is reported separately so a collection never reports
        // refreshed on rows alone.
        TrayStatusApplyResult late = ledger.ApplyObserved(TrayStatusLedger.FromGetStatus(Status(1, healthy)), book,
            freshCollection: true, walkTicket: older);
        Assert.Equal(TrayStatusApplyOutcome.Confirmed, late.Outcome);
        Assert.False(late.FreshnessSettled);
        Assert.False(book.StatusEvidenceAvailable);

        // And the ordering holds in the other direction: the newer walk
        // confirms and the older one cannot withdraw it.
        book.RecordWalkApplied(newer);
        Assert.True(book.StatusEvidenceAvailable);
        book.RecordWalkFailed(older);
        Assert.True(book.StatusEvidenceAvailable);
    }

    [Fact]
    public void FreshnessSettlementIsReportedSeparatelyFromTheRowResult()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        ConnectionStatus healthy = HealthyDrive();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, healthy)));

        // The refresh joins the old timer walk while a replacement walk —
        // installed afterwards — fails first and withdraws the freshness.
        long timer = book.BeginStatusWalk();
        long replacement = book.BeginStatusWalk();
        book.RecordWalkFailed(replacement);

        // The timer walk's reply confirms the matching rows but its
        // settlement lost the race: the collection may not report refreshed,
        // and the pass runner follows the replacement with its own walk.
        TrayStatusApplyResult joined = ledger.ApplyObserved(
            TrayStatusLedger.FromGetStatus(Status(1, healthy)), book, freshCollection: true, walkTicket: timer);
        Assert.Equal(TrayStatusApplyOutcome.Confirmed, joined.Outcome);
        Assert.False(joined.FreshnessSettled);

        // The retry walk is the newest one issued: its reply settles and only
        // then does the collection certify the status.
        long retry = book.BeginStatusWalk();
        TrayStatusApplyResult retried = ledger.ApplyObserved(
            TrayStatusLedger.FromGetStatus(Status(1, healthy)), book, freshCollection: true, walkTicket: retry);
        Assert.Equal(TrayStatusApplyOutcome.Confirmed, retried.Outcome);
        Assert.True(retried.FreshnessSettled);
        Assert.True(book.StatusEvidenceAvailable);
    }

    [Fact]
    public void EmptyNonterminalPageRetiresAnOlderIdleProof()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyFreshStatus(ledger, Status(1, HealthyDrive())));
        book.RecordStatusApplied();
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);

        // An empty page that still carries a continuation proves nothing about
        // idleness — uninspected pages exist — so it retires the older idle
        // proof instead of leaving it eligible for the celebration.
        Assert.True(book.RecordContinuationEvidence(
            DriveA, SessionGeneration, book.Epoch, book.IssueProbeTicket(DriveA), itemCount: 0, hasMore: true));
        TrayReadinessResult after = TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger));
        Assert.False(after.Ready);
        Assert.Equal(TrayReadinessFailure.WorkRecorded, after.Failure);
    }

    // ── The poll never races the user's Show-more continuation ──────────

    [Fact]
    public void PollRefreshDefersWhileAContinuationIsInFlight()
    {
        var feed = new TrayActivityFeed();
        long? continuation = feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        Assert.NotNull(continuation);
        Assert.True(feed.IsInFlight(DriveA, SessionGeneration));

        // The poll's first-page refresh must not supersede the Show-more
        // request's stamp (its response would be dropped as stale): it defers.
        Assert.Null(feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration));

        feed.End(DriveA, SessionGeneration, continuation!.Value);
        long? poll = feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration);
        Assert.NotNull(poll);
        Assert.Null(feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration));
        feed.End(DriveA, SessionGeneration, poll!.Value);
        Assert.False(feed.IsInFlight(DriveA, SessionGeneration));
    }

    [Fact]
    public void DriveAInFlightNeverBlocksDriveBsShowMore()
    {
        var feed = new TrayActivityFeed();
        long? driveA = feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        Assert.NotNull(driveA);

        // Admission is scoped to the selected feed: another drive's request —
        // and a request from an older session generation — never block it.
        Assert.NotNull(feed.TryBegin(TrayActivityRequest.Continuation, DriveB, SessionGeneration));
        Assert.NotNull(feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration + 1));
        Assert.Null(feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration));
    }

    [Fact]
    public void SupersededRequestNeitherBlocksNorReleasesTheNewerTicket()
    {
        var feed = new TrayActivityFeed();

        // A poll for A is in flight when the user switches A → B → A: each
        // switch is a reload, and the reload for A supersedes the poll.
        long? poll = feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration);
        Assert.NotNull(poll);
        feed.TryBegin(TrayActivityRequest.Reload, DriveB, SessionGeneration);
        long? reloadA = feed.TryBegin(TrayActivityRequest.Reload, DriveA, SessionGeneration);
        Assert.NotNull(reloadA);

        // The reload owns the feed while it runs …
        Assert.True(feed.IsInFlight(DriveA, SessionGeneration));
        feed.End(DriveA, SessionGeneration, reloadA!.Value);

        // … and afterwards the superseded poll neither keeps the feed busy
        // (its late end must not release the newer ticket either) nor blocks
        // a fresh Show more.
        feed.End(DriveA, SessionGeneration, poll!.Value);
        Assert.False(feed.IsInFlight(DriveA, SessionGeneration));
        Assert.NotNull(feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration));
    }

    [Fact]
    public void AReloadSupersedesAnInFlightContinuationByDesign()
    {
        var feed = new TrayActivityFeed();

        // An explicit reload is a complete replacement the user asked for: it
        // goes through, and the request stamps drop the superseded response.
        long? continuation = feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        long? reload = feed.TryBegin(TrayActivityRequest.Reload, DriveA, SessionGeneration);
        Assert.NotNull(continuation);
        Assert.NotNull(reload);
        feed.End(DriveA, SessionGeneration, continuation!.Value);
        feed.End(DriveA, SessionGeneration, reload!.Value);
        Assert.False(feed.IsInFlight(DriveA, SessionGeneration));
    }

    // ── Poll/refresh command path: decoupled status walk, queued refresh ─

    /// <summary>Records the pass steps and can hang any step on its own gate.</summary>
    private sealed class FakePass
    {
        private readonly Dictionary<string, TaskCompletionSource> _gates = new();
        private readonly HashSet<string> _delivered = new();

        public readonly List<string> Calls = new();

        public bool Cancelled { get; set; }

        /// <summary>True when the status collector reports its reply rejected.</summary>
        public bool StatusRejected { get; set; }

        /// <summary>The per-list outcomes the reload step reports.</summary>
        public TrayListOutcome[] ReloadOutcomes { get; set; } =
            { TrayListOutcome.Accepted, TrayListOutcome.Accepted, TrayListOutcome.Accepted };

        /// <summary>True when the user changed the selection after the pass was issued.</summary>
        public bool SelectionChanged { get; set; }

        /// <summary>Session generation; a change is the reconnect the steps were not issued for.</summary>
        public long Generation { get; set; } = 1;

        public TaskCompletionSource Gate(string step) =>
            _gates.TryGetValue(step, out TaskCompletionSource? gate) ? gate : _gates[step] = new TaskCompletionSource();

        /// <summary>Arms a fresh pending gate for the next call of the step
        /// (earlier waiters keep the gate they already captured).</summary>
        public void Rehang(string step) => _gates[step] = new TaskCompletionSource();

        public int Count(string step) => Calls.Count(call => call == step);

        public void Deliver(string step)
        {
            _delivered.Add(step);
            Gate(step).SetResult();
        }

        public TrayPassSteps Steps()
        {
            // Captured at issuing exactly like the tray's BuildPassSteps: a
            // reconnect after issuing retires the steps instead of letting the
            // old click act on the new session.
            long generation = Generation;
            return new TrayPassSteps
            {
                IsCancelled = () => Cancelled || generation != Generation,
                SessionGeneration = generation,
                RefreshActivity = Run("activity"),
                CollectStatus = Collect("status"),
                ProbeReadiness = Run("probes"),
                ReloadSelection = Reload("reload"),
                SelectionCurrent = () => !SelectionChanged,
            };
        }

        private Func<CancellationToken, Task> Run(string step) => async _ =>
        {
            Calls.Add(step);
            if (_gates.TryGetValue(step, out TaskCompletionSource? gate))
                await gate.Task;
        };

        /// <summary>The reload step's confirmed outcomes (a disconnected session
        /// issues no request and confirms nothing).</summary>
        private Func<CancellationToken, Task<TrayReloadOutcome>> Reload(string step) => async token =>
        {
            await Run(step)(token);
            return TrayReloadOutcome.Of(ReloadOutcomes);
        };

        /// <summary>
        /// The collector observes cancellation to abort; a reply that landed
        /// (Deliver) is an explicit delivered outcome even if a later hide
        /// cancels the token.
        /// </summary>
        private Func<CancellationToken, Task<bool>> Collect(string step) => async token =>
        {
            Calls.Add(step);
            if (_gates.TryGetValue(step, out TaskCompletionSource? gate))
                await gate.Task;
            return _delivered.Contains(step) || (!StatusRejected && !token.IsCancellationRequested);
        };
    }

    [Fact]
    public async Task PollNeverWaitsForTheStatusWalkBeforeRefreshingBytes()
    {
        var fake = new FakePass();
        fake.Gate("status"); // the full residency walk hangs on a slow drive
        var runner = new TrayPassRunner(() => fake.Cancelled);

        await runner.PollAsync(fake.Steps, CancellationToken.None);

        // The due walk is latched at the tick on its own lane, and the
        // displayed bytes and health probes refresh without waiting for it.
        Assert.Equal(new[] { "status", "activity", "probes" }, fake.Calls);
        Assert.True(runner.IsStatusWalkRunning);
    }

    [Fact]
    public async Task RepeatedPollsDoNotRepeatTheExpensiveStatusWalk()
    {
        var fake = new FakePass();
        var runner = new TrayPassRunner(() => fake.Cancelled);

        for (int tick = 0; tick < TrayPassRunner.StatusRefreshEveryPolls; tick++)
            await runner.PollAsync(fake.Steps, CancellationToken.None);

        // The 5s tick refreshes activity every time but repeats the full
        // status walk only on its own slower cadence — never solely for health.
        Assert.Equal(TrayPassRunner.StatusRefreshEveryPolls, fake.Count("activity"));
        Assert.Equal(1, fake.Count("status"));

        await runner.PollAsync(fake.Steps, CancellationToken.None);
        Assert.Equal(2, fake.Count("status"));
    }

    [Fact]
    public async Task ASlowStatusWalkNeverStallsLaterPolls()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        for (int tick = 0; tick < TrayPassRunner.StatusRefreshEveryPolls + 1; tick++)
            await runner.PollAsync(fake.Steps, CancellationToken.None);

        // Even the status-cadence tick joined the walk still in flight instead
        // of issuing a second expensive walk or waiting behind it.
        Assert.Equal(TrayPassRunner.StatusRefreshEveryPolls + 1, fake.Count("activity"));
        Assert.Equal(1, fake.Count("status"));
        Assert.True(runner.IsStatusWalkRunning);
    }

    [Fact]
    public async Task ExplicitRefreshJoinsTheRunningWalkAndAlwaysReloads()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        await runner.PollAsync(fake.Steps, CancellationToken.None);
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);

        // The refresh waits for the walk already in flight (never repeats it)
        // and then performs the requested reload.
        Assert.False(refresh.IsCompleted);
        fake.Gate("status").SetResult();
        await refresh;

        Assert.Equal(1, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task RefreshDuringPollIsQueuedAndPerformsTheReload()
    {
        var fake = new FakePass();
        fake.Gate("activity");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        Task poll = runner.PollAsync(fake.Steps, CancellationToken.None);
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);

        // The explicit refresh is never dropped during a poll: it joins the
        // running pass first.
        Assert.False(refresh.IsCompleted);
        Assert.Equal(0, fake.Count("reload"));

        fake.Gate("activity").SetResult();
        await poll;
        await refresh;

        Assert.Equal(1, fake.Count("reload"));
        Assert.True(fake.Calls.IndexOf("reload") > fake.Calls.IndexOf("probes"));
    }

    [Fact]
    public async Task APollDuringARefreshPassIsCoalesced()
    {
        var fake = new FakePass();
        fake.Gate("reload");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);
        int callsBefore = fake.Calls.Count;

        // A revision-triggered display pass during a refresh is dropped and
        // the next trigger simply retries, so passes never overlap — while
        // the readiness probes, due on their own lane, are still scheduled.
        Task poll = runner.PollAsync(fake.Steps, CancellationToken.None, timerTick: false);
        Assert.True(poll.IsCompleted);
        Assert.Equal(callsBefore + 1, fake.Calls.Count);
        Assert.Equal("probes", fake.Calls[^1]);

        fake.Gate("reload").SetResult();
        await refresh;
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task DisposalDuringTheStatusAwaitStopsTheRefreshContinuation()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);
        Assert.Equal(1, fake.Count("status"));

        // Disposal (or a reconnect) lands while the status await is in flight:
        // the continuation after it is gated and must not run the reload or the
        // probes against disposed state.
        fake.Cancelled = true;
        fake.Gate("status").SetResult();
        await refresh;

        Assert.Equal(new[] { "status" }, fake.Calls);
    }

    [Fact]
    public async Task AQueuedRefreshAfterDisposalNeverReloads()
    {
        var fake = new FakePass();
        fake.Gate("activity");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        Task poll = runner.PollAsync(fake.Steps, CancellationToken.None, timerTick: false);
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);

        // The refresh's status collection runs eagerly on its own lane (it
        // never waits behind the display pass), so only the reload queues
        // behind the poll.
        // The probes are scheduled at the tick on their own lane even while
        // the display pass is busy: a previous idle probe is never the badge's
        // evidence for a run that never refreshed it.
        Assert.Equal(new[] { "activity", "probes", "status" }, fake.Calls);

        fake.Cancelled = true;
        fake.Gate("activity").SetResult();
        await poll;
        await refresh;

        // Neither the rest of the poll nor the queued reload continues after
        // disposal.
        Assert.Equal(new[] { "activity", "probes", "status" }, fake.Calls);
    }

    [Fact]
    public async Task RejectedStatusRefreshesTheOtherListsButSaysItWasNotRefreshed()
    {
        var fake = new FakePass { StatusRejected = true };
        var runner = new TrayPassRunner(() => fake.Cancelled);

        TrayRefreshOutcome outcome = await runner.RefreshAsync(fake.Steps, CancellationToken.None);

        // A rejected collection certifies no fresh status: the refresh reports
        // that instead of proceeding as if the snapshot were confirmed —
        // while the other lists still refresh.
        Assert.False(outcome.StatusConfirmed);
        Assert.True(outcome.Lists.Complete);
        Assert.Equal(new[] { "status", "reload", "probes" }, fake.Calls);
        Assert.Equal("Status not refreshed; the other lists were refreshed.",
            TrayRefreshReport.Text(outcome.StatusConfirmed, outcome.Lists));
    }

    [Fact]
    public async Task ReloadSkippedWhenTheSelectionChangedMidPass()
    {
        var fake = new FakePass();
        var runner = new TrayPassRunner(() => fake.Cancelled);

        // The user switches connections while the account-wide status walk is
        // slow: the new selection reloads through its own trigger, and this
        // pass must not clear its loaded pages or continuations. The status
        // collection still counts.
        fake.SelectionChanged = true;
        TrayRefreshOutcome outcome = await runner.RefreshAsync(fake.Steps, CancellationToken.None);

        Assert.True(outcome.StatusConfirmed);
        Assert.DoesNotContain("reload", fake.Calls);
        Assert.Contains("probes", fake.Calls);
        Assert.True(outcome.Lists.NothingRefreshed);
    }

    [Fact]
    public async Task RefreshClaimsOnlyWhatTheReloadActuallyConfirmed()
    {
        // A skipped occupied slot and a recorded failure are not "refreshed":
        // the report names only the part that was confirmed.
        var fake = new FakePass
        {
            StatusRejected = true,
            ReloadOutcomes = new[] { TrayListOutcome.Accepted, TrayListOutcome.Skipped, TrayListOutcome.Failed },
        };
        var runner = new TrayPassRunner(() => fake.Cancelled);

        TrayRefreshOutcome outcome = await runner.RefreshAsync(fake.Steps, CancellationToken.None);

        Assert.False(outcome.StatusConfirmed);
        Assert.True(outcome.Lists.Partial);
        Assert.Equal("Status not refreshed; some lists refreshed.",
            TrayRefreshReport.Text(outcome.StatusConfirmed, outcome.Lists));
    }

    [Fact]
    public void ReloadOutcomeCountsAcceptedSkippedAndFailed()
    {
        TrayReloadOutcome all = TrayReloadOutcome.Of(
            TrayListOutcome.Accepted, TrayListOutcome.Accepted, TrayListOutcome.Accepted);
        Assert.True(all.Complete);
        Assert.False(all.Partial);
        Assert.False(all.NothingRefreshed);

        // A skipped occupied slot and a recorded failure never count as
        // refreshed …
        TrayReloadOutcome mixed = TrayReloadOutcome.Of(
            TrayListOutcome.Accepted, TrayListOutcome.Skipped, TrayListOutcome.Failed);
        Assert.False(mixed.Complete);
        Assert.True(mixed.Partial);

        // … a deferred replacement refill is not an acceptance either …
        TrayReloadOutcome deferred = TrayReloadOutcome.Of(
            TrayListOutcome.Accepted, TrayListOutcome.Deferred, TrayListOutcome.Accepted);
        Assert.False(deferred.Complete);
        Assert.True(deferred.Partial);

        // … and a reload that confirmed nothing claims nothing.
        Assert.True(TrayReloadOutcome.Of().NothingRefreshed);
        Assert.True(TrayReloadOutcome.Of(
            TrayListOutcome.Failed, TrayListOutcome.Skipped, TrayListOutcome.Deferred).NothingRefreshed);
    }

    [Fact]
    public void RefreshReportNamesOnlyConfirmedOutcomes()
    {
        TrayReloadOutcome complete = TrayReloadOutcome.Of(
            TrayListOutcome.Accepted, TrayListOutcome.Accepted, TrayListOutcome.Accepted);
        TrayReloadOutcome partial = TrayReloadOutcome.Of(
            TrayListOutcome.Accepted, TrayListOutcome.Skipped, TrayListOutcome.Failed);
        TrayReloadOutcome nothing = TrayReloadOutcome.Nothing;

        // The report is the persistent record of a completed action: past
        // tense only, so a later disconnect or failed status poll can never
        // contradict a stale "status is current" claim.
        Assert.Equal("Refreshed the lists and status.", TrayRefreshReport.Text(true, complete));
        Assert.Equal("Status refreshed; some lists did not refresh.", TrayRefreshReport.Text(true, partial));
        Assert.Equal("Status refreshed; the lists did not refresh.", TrayRefreshReport.Text(true, nothing));
        Assert.Equal("Status not refreshed; the other lists were refreshed.", TrayRefreshReport.Text(false, complete));
        Assert.Equal("Status not refreshed; some lists refreshed.", TrayRefreshReport.Text(false, partial));
        Assert.Equal("Nothing was refreshed.", TrayRefreshReport.Text(false, nothing));
    }

    // ── Reopening the panel: deferred clicks and missing history ───────

    [Fact]
    public void ReopenRetainsTheDeferredRequestUntilItIsAccepted()
    {
        var deferred = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2");
        TrayReopenPlan plan = TrayReopen.Plan(
            selectionDirty: false, deferred, DriveA, SessionGeneration, historyLoaded: true);
        Assert.Equal(TrayReopenAction.ReplayActivity, plan.Action);
        Assert.True(plan.KeepsDeferred);
        Assert.Equal("c2", plan.Replay!.Value.Cursor);
        Assert.False(plan.RequestHistory);

        // A replay the next hide cancels is still owed — only the acceptance
        // of the exact request (its connection, generation and cursor)
        // retires it.
        Assert.True(plan.Replay!.Value.Matches(DriveA, SessionGeneration, "c2"));
        Assert.False(plan.Replay!.Value.Matches(DriveA, SessionGeneration, "c3"));
        Assert.False(plan.Replay!.Value.Matches(DriveA, SessionGeneration + 1, "c2"));
        Assert.False(plan.Replay!.Value.Matches(DriveB, SessionGeneration, "c2"));
    }

    [Fact]
    public void ReopenRequestsOnlyTheMissingHistoryHeadForAnUnchangedSelection()
    {
        TrayReopenPlan missing = TrayReopen.Plan(
            selectionDirty: false, null, DriveA, SessionGeneration, historyLoaded: false);
        Assert.Equal(TrayReopenAction.HistoryHead, missing.Action);
        Assert.True(missing.RequestHistory);
        Assert.False(missing.KeepsDeferred);

        // Nothing missing and nothing deferred: the reopen loads nothing.
        Assert.Equal(TrayReopenAction.Nothing,
            TrayReopen.Plan(selectionDirty: false, null, DriveA, SessionGeneration, historyLoaded: true).Action);

        // A changed selection is the full reload (and supersedes the
        // deferred), and a stale deferred request is dropped rather than
        // replayed against the new selection.
        var stale = new TrayDeferredActivityRequest(DriveB, SessionGeneration, "c2");
        Assert.Equal(TrayReopenAction.FullReload,
            TrayReopen.Plan(selectionDirty: true, stale, DriveA, SessionGeneration, historyLoaded: true).Action);
        TrayReopenPlan dropped = TrayReopen.Plan(
            selectionDirty: false, stale, DriveA, SessionGeneration, historyLoaded: true);
        Assert.Equal(TrayReopenAction.Nothing, dropped.Action);
        Assert.False(dropped.KeepsDeferred);

        // A replay blocked on the activity slot never blocks the missing
        // history head behind it: both are requested for the reopen.
        TrayReopenPlan replayPlusHistory = TrayReopen.Plan(
            selectionDirty: false, new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2"),
            DriveA, SessionGeneration, historyLoaded: false);
        Assert.Equal(TrayReopenAction.ReplayActivity, replayPlusHistory.Action);
        Assert.True(replayPlusHistory.RequestHistory);
    }

    [Fact]
    public void DeferredRequestSurvivesAReplayCancelledByAHide()
    {
        var slot = new TrayDeferredActivitySlot();
        // The exact request is stored before any run-or-defer branch: even a
        // visible retry can be cancelled by the next hide …
        slot.Store(DriveA, SessionGeneration, "c2");

        // … and nothing accepted it, so the reopen after that replays the
        // same click instead of losing it.
        TrayReopenPlan replay = TrayReopen.Plan(
            selectionDirty: false, slot.Current, DriveA, SessionGeneration, historyLoaded: true);
        Assert.Equal(TrayReopenAction.ReplayActivity, replay.Action);
        Assert.True(replay.KeepsDeferred);
        Assert.Equal("c2", replay.Replay!.Value.Cursor);

        // Another drive's response never retires this click, and neither does
        // the same cursor from a retired session.
        slot.Accept(DriveB, SessionGeneration, "c2");
        Assert.NotNull(slot.Current);
        slot.Accept(DriveA, SessionGeneration + 1, "c2");
        Assert.NotNull(slot.Current);

        // Only the acceptance of the exact request retires it.
        slot.Accept(DriveA, SessionGeneration, "c2");
        Assert.Null(slot.Current);
    }

    [Fact]
    public void DeferredContinuationRetiresWhenTheFeedCursorMovesOn()
    {
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2");
        // A successful head refill replaced the feed's cursor (or made the
        // feed terminal): the deferred click would page from an obsolete
        // position and retires.
        slot.ReconcileFeed("c9");
        Assert.Null(slot.Current);

        // A deferred head refresh always survives a head refill …
        slot.Store(DriveA, SessionGeneration, null);
        slot.ReconcileFeed("c9");
        Assert.NotNull(slot.Current);

        // … and a continuation still addressing the live cursor stays owed.
        slot.Supersede();
        slot.Store(DriveA, SessionGeneration, "c9");
        slot.ReconcileFeed("c9");
        Assert.NotNull(slot.Current);
    }

    [Fact]
    public void BlockedRefillHandsOffToTheRequestSlotsRelease()
    {
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2");

        // The reopen refill could not start: a dying request still held the
        // slot. The hand-off runs when that slot releases — exactly once —
        // and the refill replans from the retained request.
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        Assert.False(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        Assert.Equal(TrayReopenAction.ReplayActivity,
            TrayReopen.Plan(selectionDirty: false, slot.Current, DriveA, SessionGeneration, historyLoaded: true).Action);

        // A deliberate supersession retires everything deferred.
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);
        slot.Supersede();
        Assert.False(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        Assert.Null(slot.Current);
    }

    [Fact]
    public void HandOffsReleaseOnlyTheirOwnWaitingWork()
    {
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2");

        // The activity replay and the history refill both waited on live
        // slots …
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);
        slot.Blocked(TrayRequestKind.History, DriveA, SessionGeneration);

        // … and only the slot that releases runs its own waiting work: the
        // failed activity replay may not consume the history hand-off and
        // restart itself until the history request finishes.
        Assert.False(slot.TakeHandoff(TrayRequestKind.Activity, DriveB, SessionGeneration));
        Assert.False(slot.TakeHandoff(TrayRequestKind.History, DriveA, SessionGeneration + 1));
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        Assert.False(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        Assert.True(slot.TakeHandoff(TrayRequestKind.History, DriveA, SessionGeneration));
    }

    [Fact]
    public void HeadRefillNeverDisplacesAnOwedContinuation()
    {
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2");

        // A head refill — even one crossing a status recovery — may not
        // overwrite the owed click, and a head response being accepted leaves
        // the click owed.
        slot.Store(DriveA, SessionGeneration, cursor: null);
        Assert.Equal("c2", slot.Current!.Value.Cursor);
        slot.Accept(DriveA, SessionGeneration, cursor: null);
        Assert.NotNull(slot.Current);

        // A head for another feed may not take the slot either …
        slot.Store(DriveB, SessionGeneration, cursor: null);
        Assert.Equal("c2", slot.Current!.Value.Cursor);

        // … while a newer click replaces the older one.
        slot.Store(DriveA, SessionGeneration, "c9");
        Assert.Equal("c9", slot.Current!.Value.Cursor);

        // And only the click's own success retires it.
        slot.Accept(DriveA, SessionGeneration, "c9");
        Assert.Null(slot.Current);
    }

    [Fact]
    public void ResponseEvidenceAppliesPerDriveWhileRowsGateOnTheSelection()
    {
        // A valid response records its drive's evidence and clears that
        // drive's recorded error even when another connection is now
        // selected: only the displayed rows and cursors gate on the selection.
        Assert.Equal(TrayResponseDisposition.Display, TrayResponsePolicy.Decide(
            stampCurrent: true, sessionCurrent: true, evidenceFresh: true, selectionMatches: true));
        Assert.Equal(TrayResponseDisposition.DriveOnly, TrayResponsePolicy.Decide(
            stampCurrent: true, sessionCurrent: true, evidenceFresh: true, selectionMatches: false));

        // A superseded stamp or a retired session is dead on arrival, and
        // stale evidence applies nothing at all (the head refills instead).
        Assert.Equal(TrayResponseDisposition.Dead, TrayResponsePolicy.Decide(
            stampCurrent: false, sessionCurrent: true, evidenceFresh: true, selectionMatches: true));
        Assert.Equal(TrayResponseDisposition.Dead, TrayResponsePolicy.Decide(
            stampCurrent: true, sessionCurrent: false, evidenceFresh: true, selectionMatches: true));
        Assert.Equal(TrayResponseDisposition.StaleEvidence, TrayResponsePolicy.Decide(
            stampCurrent: true, sessionCurrent: true, evidenceFresh: false, selectionMatches: true));
    }

    // ── Forward send progress is never displayed as durable ────────────

    /// <summary>The exact wording the tray row shows (identity byte formatter).</summary>
    private static string Progress(ulong durable, ulong? total, ulong? sending) =>
        TrayActivityProgress.Text(durable, total, sending, bytes => $"{bytes}B");

    [Fact]
    public void DownloadsAndSettledWorkShowOnlyDurableBytes()
    {
        // Downloads and metadata work carry no send estimate: the durable
        // figure is the whole story and the wording is unchanged.
        Assert.Equal("50B of 100B", Progress(50, 100, null));
        Assert.Equal("50B · total size unknown", Progress(50, null, null));

        // A lagging or equal send estimate never replaces or shrinks the
        // durable figure.
        Assert.Equal("50B of 100B", Progress(50, 100, 20));
        Assert.Equal("50B of 100B", Progress(50, 100, 50));
    }

    [Fact]
    public void InFlightUploadBytesAreShownAsForwardProgressNeverAsUploaded()
    {
        // A fully processed upload whose CAS commit is blocked or rejected:
        // the estimate reached the total while nothing is durable. The row
        // shows the movement as forward progress and keeps 0 visible as
        // uploaded — never "100B of 100B" alone, which would read as done.
        Assert.Equal("100B of 100B processed · 0B uploaded", Progress(0, 100, 100));
        Assert.Equal("12B of 100B processed · 0B uploaded", Progress(0, 100, 12));

        // Unknown total keeps the same distinction.
        Assert.Equal("12B processed · 0B uploaded · total size unknown", Progress(0, null, 12));

        // Partially durable: both figures are shown, each with its own label.
        Assert.Equal("60B of 100B processed · 40B uploaded", Progress(40, 100, 60));
    }

    [Fact]
    public void SendProgressOptInIsOmittedUnlessTheFeatureWasAdvertised()
    {
        // Without the advertised feature the client sends no flag at all: a
        // pre-feature provider's strict decoder never sees the member.
        var request = new ListActivityRequest { ConnectionId = DriveA, Limit = 50, IncludeSendProgress = null };
        string text = Encoding.UTF8.GetString(ProtocolJson.SerializeCanonical(request));
        Assert.DoesNotContain("include_send_progress", text, StringComparison.Ordinal);

        // With the feature the client opts in with true — the only value that
        // requests estimates.
        text = Encoding.UTF8.GetString(ProtocolJson.SerializeCanonical(request with { IncludeSendProgress = true }));
        Assert.Contains("\"include_send_progress\":true", text, StringComparison.Ordinal);
    }

    // ── Recovery epochs and probe tickets reject superseded results ─────

    /// <summary>The exact status application the tray runs (records + evidence).</summary>
    private static bool ApplyObservedStatus(TrayStatusLedger ledger, TraySyncEvidenceBook book, GetStatusResult result, bool freshCollection = true) =>
        StatusOutcome(ledger, book, result, freshCollection).Outcome == TrayStatusApplyOutcome.Applied;

    /// <summary>The full outcome of one status application (applied/confirmed/rejected
    /// plus whether this walk's settlement landed).</summary>
    private static TrayStatusApplyResult StatusOutcome(TrayStatusLedger ledger, TraySyncEvidenceBook book, GetStatusResult result, bool freshCollection = true) =>
        ledger.ApplyObserved(TrayStatusLedger.FromGetStatus(result), book, freshCollection);

    [Fact]
    public void ProbeResultsIssuedBeforeARecoveryAreRejected()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));

        // A probe goes out; while it is in flight the status collection fails
        // and then recovers with a fresh snapshot.
        long issuedEpoch = book.Epoch;
        long issuedTicket = book.IssueProbeTicket(DriveA);
        book.RecordStatusCollectionFailed();
        Assert.True(ApplyObservedStatus(ledger, book, Status(2, HealthyDrive())));

        // The old empty result comes back after the recovery: clearing the
        // dictionary cannot invalidate an outstanding request, so the result is
        // rejected as stale — it must never look idle after the status changed.
        Assert.False(book.RecordProbe(Idle(DriveA), issuedEpoch, issuedTicket));
        Assert.Equal(TrayReadinessFailure.ActivityUnknown,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // Its late cancellation may not erase evidence gathered after the
        // recovery either.
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.False(book.RemoveProbe(DriveA, issuedEpoch, issuedTicket));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);
    }

    [Fact]
    public void OlderProbeResultsNeverOverwriteNewerOnes()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));

        // The selection reload's first-page probe goes out first and the poll's
        // bounded probe follows; the newer one reports work and answers first.
        long reloadEpoch = book.Epoch;
        long reloadTicket = book.IssueProbeTicket(DriveA);
        long pollTicket = book.IssueProbeTicket(DriveA);
        Assert.True(book.RecordProbe(Work(DriveA), book.Epoch, pollTicket));

        // The older empty page lands afterwards: it must never overwrite the
        // newer work evidence …
        Assert.False(book.RecordProbe(Idle(DriveA), reloadEpoch, reloadTicket));
        Assert.Equal(TrayReadinessFailure.WorkRecorded,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // … and neither may its superseded failure or cancellation.
        Assert.False(book.RecordProbe(TrayActivityProbe.FailedProbe(DriveA, SessionGeneration), reloadEpoch, reloadTicket));
        Assert.False(book.RemoveProbe(DriveA, reloadEpoch, reloadTicket));
        Assert.Equal(TrayReadinessFailure.WorkRecorded,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
    }

    [Fact]
    public void ConfirmingFullSnapshotAfterAnOutageRestoresFreshnessWithoutRebuildingRows()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        ConnectionStatus healthy = HealthyDrive();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, healthy)));
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        ConnectionStatus applied = ledger.Records[DriveA];

        book.RecordStatusCollectionFailed();
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // The next full collection confirms exactly the sequence already
        // applied: the rows stay deduplicated (nothing rebuilds) …
        Assert.False(ApplyObservedStatus(ledger, book, Status(1, healthy), freshCollection: true));
        Assert.Same(applied, ledger.Records[DriveA]);
        // … and the confirming snapshot restores the freshness — and its
        // conservative probe invalidation.
        Assert.True(book.StatusEvidenceAvailable);
        Assert.Equal(TrayReadinessFailure.ActivityUnknown,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);

        // A genuinely older result is dead on arrival: it restores nothing.
        book.RecordStatusCollectionFailed();
        Assert.False(ApplyObservedStatus(ledger, book, Status(0, healthy)));
        Assert.False(book.StatusEvidenceAvailable);
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
    }

    [Fact]
    public void EqualSequenceConflictingSnapshotNeverCertifiesTheOldRows()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));
        ConnectionStatus applied = ledger.Records[DriveA];
        book.RecordStatusCollectionFailed();

        // A full snapshot at the applied sequence that CONFLICTS with the
        // retained rows is not a confirmation: the old healthy row may not be
        // certified by it (and it may not replace the row either).
        Assert.False(ApplyObservedStatus(ledger, book, Status(1, StaleOfflineDrive()), freshCollection: true));
        Assert.Same(applied, ledger.Records[DriveA]);
        Assert.False(book.StatusEvidenceAvailable);
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
    }

    /// <summary>A live delta event (not a snapshot), as the status stream delivers.</summary>
    private static StatusChangedEvent Delta(ulong sequence, params ConnectionStatus[] changes) => new()
    {
        Sequence = sequence,
        Snapshot = false,
        Account = new AccountStatus { State = AuthenticationState.SignedIn },
        Changes = changes,
    };

    [Fact]
    public void NewerDeltaNeverMarksOtherDrivesFreshAfterAFailedCollection()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));
        book.RecordStatusCollectionFailed();

        // A newer delta for drive B refreshes only B's row; drive A's retained
        // status is not certified by it and the collection stays unproven.
        Assert.Equal(TrayStatusApplyOutcome.Applied,
            ledger.ApplyObserved(Delta(2, Drive(DriveB, BaselineB, BaselineB, BaselineB)), book, freshCollection: false).Outcome);
        Assert.False(book.StatusEvidenceAvailable);
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // Only the confirming full snapshot recovers globally.
        Assert.True(ApplyObservedStatus(ledger, book, Status(3, ledger.Records[DriveA], ledger.Records[DriveB]), freshCollection: true));
        Assert.True(book.StatusEvidenceAvailable);
    }

    // ── Bounded retention and continuation rebase ───────────────────────

    private static ActivityRecord[] Batch(int count) =>
        Enumerable.Range(0, count).Select(_ => Activity(Guid.NewGuid(), 0)).ToArray();

    [Fact]
    public void BoundedRetentionAlwaysIncludesTheRequestedPage()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ActivityRecord[] first = Batch(50);
        ActivityRecord[] second = Batch(50);
        ActivityRecord[] third = Batch(50);
        ActivityRecord[] fourth = Batch(50);
        ActivityRecord[] fifth = Batch(50);
        ApplyFirstPage(feed, rows, "p2", replace: true, first);
        ApplyContinuation(feed, rows, "p3", second);
        ApplyContinuation(feed, rows, "p4", third);
        ApplyContinuation(feed, rows, "p5", fourth);
        ApplyContinuation(feed, rows, "p6", fifth);

        // A long sync can never accumulate an unbounded list of completed
        // files: retention is a bounded window …
        Assert.Equal(TrayActivityFeed.MaxRetainedRows, rows.Count);
        // … and it always includes the page the user just requested; the
        // least recently observed rows fall out first, never the fifth page.
        Assert.Contains(rows, row => row.Record.ActivityId == fifth[0].ActivityId);
        Assert.DoesNotContain(rows, row => row.Record.ActivityId == first[0].ActivityId);

        // A dropped row is forgotten entirely and may reappear when a later
        // page reobserves it.
        ApplyFirstPage(feed, rows, "p2", replace: false, first[0]);
        Assert.Equal(first[0].ActivityId, rows[0].Record.ActivityId);
    }

    [Fact]
    public void ExhaustedFeedRebasesContinuationWhenItGrowsAgain()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, "p2", replace: true, Activity(ActA, 0), Activity(ActB, 0));
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActC, 0));
        Assert.False(feed.HasMore);

        // The feed later grows: the fresh head is non-terminal again and the
        // exhausted continuation rebases on the fresh cursor so Show more
        // resumes instead of staying disabled forever.
        ApplyFirstPage(feed, rows, "p2b", replace: false, Activity(ActD, 0), Activity(ActA, 0));
        Assert.True(feed.HasMore);
        Assert.Equal("p2b", feed.Cursor);

        // Resuming reobserves retained rows with newer bytes: they update in
        // place without duplicates, and unseen rows append.
        ApplyContinuation(feed, rows, "p3", Activity(ActA, 20), Activity(ActE, 0));
        Assert.Equal(new[] { ActD, ActA, ActB, ActC, ActE }, rows.Select(row => row.Record.ActivityId));
        Assert.Equal(20ul, Assert.Single(rows, row => row.Record.ActivityId == ActA).Record.BytesCompleted);
        Assert.Equal("p3", feed.Cursor);
    }

    [Fact]
    public void ExhaustedFeedNeverRebasesWithoutEvidenceOfGrowth()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ActivityRecord[] head = Batch(50);
        ApplyFirstPage(feed, rows, "p2", replace: true, head);
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActA, 0));
        Assert.False(feed.HasMore);

        // An unchanged listing keeps the exhausted state: the page-one cursor
        // must not come back on every poll just because the head still has a
        // continuation — Show more would only re-fetch the same final record.
        ApplyFirstPage(feed, rows, "p2", replace: false, head);
        Assert.False(feed.HasMore);
        Assert.Null(feed.Cursor);

        // A genuinely new record is evidence of growth and rebases the
        // continuation so paging resumes.
        ActivityRecord[] grew = Batch(1).Concat(head.Take(49)).ToArray();
        ApplyFirstPage(feed, rows, "p2", replace: false, grew);
        Assert.True(feed.HasMore);
        Assert.Equal("p2", feed.Cursor);
    }

    [Fact]
    public void RebasedContinuationUpdatesRetainedRowsWithoutDuplicates()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, "p2", replace: true, Activity(ActA, 0), Activity(ActB, 0));
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActC, 0));
        ApplyFirstPage(feed, rows, "p2b", replace: false, Activity(ActD, 0));
        Assert.True(feed.HasMore);

        // The rebased continuation reobserves A with newer bytes and a new E:
        // A updates in place — no duplicate row and no stale copy kept — and
        // E appends.
        ApplyContinuation(feed, rows, "p3", Activity(ActA, 60), Activity(ActE, 0));

        Assert.Equal(new[] { ActD, ActA, ActB, ActC, ActE }, rows.Select(row => row.Record.ActivityId));
        Assert.Equal(60ul, Assert.Single(rows, row => row.Record.ActivityId == ActA).Record.BytesCompleted);
    }

    // ── The load owns its cancellation (no disposed source between pages) ─

    [Fact]
    public void SupersededLoadNeverObservesADisposedCancellationSource()
    {
        using var lifetime = new CancellationTokenSource();
        using var request = new CancellationTokenSource();
        var scope = new TrayLoadScope(lifetime.Token, request.Token);
        CancellationToken captured = scope.Token;   // captured before the first await

        // A newer load supersedes this one: it only cancels …
        scope.Cancel();
        Assert.True(scope.IsCancelled);
        Assert.True(captured.IsCancellationRequested);

        // … and the load disposes its own scope in its completion path. The
        // captured token stays safe to observe — the old shape read
        // CancellationTokenSource.Token between pages and threw here.
        scope.Dispose();
        Assert.True(captured.IsCancellationRequested);
        Assert.True(scope.IsCancelled);
    }

    [Fact]
    public void LoadScopeFollowsItsParentTokens()
    {
        using var lifetime = new CancellationTokenSource();
        using var request = new CancellationTokenSource();
        using var scope = new TrayLoadScope(lifetime.Token, request.Token);

        Assert.False(scope.IsCancelled);
        request.Cancel();
        Assert.True(scope.IsCancelled);
        Assert.True(scope.Token.IsCancellationRequested);
    }

    // ── Walk scheduling and cancelled-walk retries ──────────────────────

    [Fact]
    public async Task RevisionTriggeredPassesNeverScheduleStatusWalks()
    {
        var fake = new FakePass();
        var runner = new TrayPassRunner(() => fake.Cancelled);

        for (int nudge = 0; nudge < TrayPassRunner.StatusRefreshEveryPolls * 2; nudge++)
            await runner.PollAsync(fake.Steps, CancellationToken.None, timerTick: false);

        // Full walks belong to the visible timer alone: revision nudges never
        // schedule one nor consume the cadence.
        Assert.Equal(0, fake.Count("status"));
        await runner.PollAsync(fake.Steps, CancellationToken.None);
        Assert.Equal(1, fake.Count("status"));
    }

    [Fact]
    public async Task ExplicitRefreshRetriesWhenTheJoinedWalkDeliveredNothing()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var visibility = new CancellationTokenSource();

        // A timer walk starts under the panel-visibility token and hangs …
        await runner.PollAsync(fake.Steps, visibility.Token);
        // … then the panel hides and the visibility token is cancelled.
        visibility.Cancel();

        // The refresh joins the running walk: only the collector's explicit
        // outcome decides — the token alone never marks it uncollected.
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);
        Assert.Equal(1, fake.Count("status"));
        Assert.False(refresh.IsCompleted);

        // The collector observes the cancellation and reports no delivery, so
        // the refresh retries under the explicit caller's token and then
        // performs the reload.
        fake.Gate("status").SetResult();
        await refresh;
        Assert.Equal(2, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task TimerTickLatchesTheDueWalkEvenWhileARevisionPassRuns()
    {
        var fake = new FakePass();
        fake.Gate("activity");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        // An activity revision keeps the display lane busy …
        Task revision = runner.PollAsync(fake.Steps, CancellationToken.None, timerTick: false);
        // … when a visible timer tick arrives.
        Task tick = runner.PollAsync(fake.Steps, CancellationToken.None);

        // The tick's display work coalesces, but the due walk is latched at
        // the tick itself and runs on its own lane under the visibility token.
        Assert.True(tick.IsCompleted);
        Assert.Equal(1, fake.Count("status"));

        fake.Gate("activity").SetResult();
        await revision;
    }

    [Fact]
    public async Task QueuedRefreshActsOnlyOnTheSessionThatIssuedIt()
    {
        var fake = new FakePass();
        fake.Gate("activity");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        Task poll = runner.PollAsync(fake.Steps, CancellationToken.None, timerTick: false);
        Task<TrayRefreshOutcome> refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);

        // The provider reconnects while the reload waits behind the pass. The
        // status collection already ran for the old session; only the reload
        // queues.
        fake.Generation = 8;
        fake.Gate("activity").SetResult();
        await poll;
        TrayRefreshOutcome outcome = await refresh;

        // The old click was issued for the retired session: capturing the
        // generation after the wait would let it reload against the new one.
        // The probes are scheduled at the tick on their own lane even while
        // the display pass is busy: a previous idle probe is never the badge's
        // evidence for a run that never refreshed it.
        Assert.Equal(new[] { "activity", "probes", "status" }, fake.Calls);
        // The queued reload never ran, so the outcome may not claim the lists
        // were refreshed — and the caller ignores the retired completion
        // entirely.
        Assert.True(outcome.StatusConfirmed);
        Assert.False(outcome.Lists.Complete);
        Assert.True(outcome.Lists.NothingRefreshed);
    }

    // ── Superseded head pages and continuation evidence ─────────────────

    [Fact]
    public void SupersededHeadPagesNeverRepaintTheDisplay()
    {
        var book = new TraySyncEvidenceBook();
        long headTicket = book.IssueProbeTicket(DriveA);
        long probeTicket = book.IssueProbeTicket(DriveA);
        Assert.False(book.IsSupersededEvidence(DriveA, headTicket));

        // The newer bounded probe result is accepted first …
        Assert.True(book.RecordProbe(Work(DriveA), book.Epoch, probeTicket));

        // … so the older head page must not repaint (or clear) the displayed
        // rows; the display head is retried instead, and its retry carries a
        // ticket newer than the accepted evidence.
        Assert.True(book.IsSupersededEvidence(DriveA, headTicket));
        long retryTicket = book.IssueProbeTicket(DriveA);
        Assert.False(book.IsSupersededEvidence(DriveA, retryTicket));
    }

    [Fact]
    public void NonemptyContinuationIsWorkEvidenceAndEmptyNeverProvesIdle()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));

        // An empty terminal continuation proves nothing: it may sit behind
        // earlier pages that hold active work, so nothing is recorded.
        Assert.False(book.RecordContinuationEvidence(
            DriveA, SessionGeneration, book.Epoch, book.IssueProbeTicket(DriveA), itemCount: 0, hasMore: false));
        Assert.Equal(TrayReadinessFailure.ActivityUnknown,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // An empty page that still carries a continuation is nonterminal
        // evidence: uninspected pages exist, so idle can never be proven on it
        // (and an older idle proof retires — see
        // EmptyNonterminalPageRetiresAnOlderIdleProof).
        Assert.True(book.RecordContinuationEvidence(
            DriveA, SessionGeneration, book.Epoch, book.IssueProbeTicket(DriveA), itemCount: 0, hasMore: true));
        Assert.Equal(TrayReadinessFailure.WorkRecorded,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);

        // A nonempty continuation is positive work evidence, recorded against
        // the shared per-drive ticket.
        Assert.True(book.RecordContinuationEvidence(
            DriveA, SessionGeneration, book.Epoch, book.IssueProbeTicket(DriveA), itemCount: 3, hasMore: false));
        Assert.Equal(TrayReadinessFailure.WorkRecorded,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
    }

    [Fact]
    public void EvictedHeadAtTheRetentionBoundIsNotFeedGrowth()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ActivityRecord[] head = Batch(50);
        ApplyFirstPage(feed, rows, "p2", replace: true, head);
        ApplyContinuation(feed, rows, "p3", Batch(50));
        ApplyContinuation(feed, rows, "p4", Batch(50));
        ApplyContinuation(feed, rows, "p5", Batch(50));
        ApplyContinuation(feed, rows, nextCursor: null, Batch(50));
        Assert.False(feed.HasMore);
        Assert.Equal(TrayActivityFeed.MaxRetainedRows, rows.Count);

        // The stable 250-record listing reobserves page one unchanged: the
        // eviction of the original head at the bound is not growth, so the
        // exhausted feed never reopens its cursor and Show more never
        // reappears for the same final record.
        ApplyFirstPage(feed, rows, "p2", replace: false, head);
        Assert.False(feed.HasMore);
        Assert.Null(feed.Cursor);
    }

    // ── Walk retries respect the issuing session and the lane ────────────

    [Fact]
    public async Task WalkRetryAfterCancellationChecksTheIssuingGeneration()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var walkToken = new CancellationTokenSource();

        await runner.PollAsync(fake.Steps, walkToken.Token);                         // walk #1 hangs
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);      // joins walk #1
        Assert.Equal(1, fake.Count("status"));

        // The provider reconnects while the refresh waits on the walk, and the
        // joined walk is then cancelled.
        fake.Generation = 8;
        walkToken.Cancel();
        fake.Gate("status").SetResult();
        await refresh;

        // The old click is retired with its session: no retry walk, no reload —
        // only the poll's own pass ran.
        Assert.Equal(new[] { "status", "activity", "probes" }, fake.Calls);
    }

    [Fact]
    public async Task WalkRetryNeverRacesAReplacementWalk()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var walkToken = new CancellationTokenSource();

        await runner.PollAsync(fake.Steps, walkToken.Token);                         // walk #1 hangs
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);      // joins walk #1
        walkToken.Cancel();

        // Another trigger's timer tick latches a replacement walk while the
        // refresh waits on the cancelled one.
        for (int tick = 0; tick < TrayPassRunner.StatusRefreshEveryPolls; tick++)
            await runner.PollAsync(fake.Steps, CancellationToken.None);
        Assert.Equal(2, fake.Count("status"));

        fake.Gate("status").SetResult();
        await refresh;

        // The refresh accepted the replacement walk's collection instead of
        // racing it with a third walk, and still performed its reload.
        Assert.Equal(2, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task OldSessionWalkNeverSatisfiesANewSessionRefresh()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        await runner.PollAsync(fake.Steps, CancellationToken.None);              // walk #1 (session 1) hangs
        fake.Generation = 8;                                                     // the provider reconnects
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);  // issued for session 8

        // The old walk's token is live and it delivers — but a live token
        // proves nothing about the session now asking, so the refresh runs its
        // own walk instead of proceeding on the old collection.
        fake.Gate("status").SetResult();
        await refresh;

        Assert.Equal(2, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    // ── Contradictory collections and wire-identical confirmations ──────

    [Fact]
    public void ContradictoryFullCollectionWithdrawsReadinessWhileRetainingRows()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        Assert.True(ApplyObservedStatus(ledger, book, Status(1, HealthyDrive())));
        Assert.True(book.RecordProbe(Idle(DriveA), book.Epoch, book.IssueProbeTicket(DriveA)));
        Assert.True(TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Ready);
        ConnectionStatus applied = ledger.Records[DriveA];

        // A full collection at the applied sequence reporting Offline
        // contradicts the retained healthy row: the readiness evidence
        // withdraws while the rows stay on display.
        Assert.False(ApplyObservedStatus(ledger, book, Status(1, StaleOfflineDrive()), freshCollection: true));
        Assert.False(book.StatusEvidenceAvailable);
        Assert.Same(applied, ledger.Records[DriveA]);
        Assert.Equal(TrayReadinessFailure.StatusStale,
            TraySyncReadiness.Evaluate(ledger.Records.Values.ToList(), Snapshot(book, ledger)).Failure);
    }

    [Fact]
    public void SeparatelyDecodedIdenticalSnapshotsConfirmEachOther()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        byte[] wire = ProtocolJson.SerializeCanonical(HealthyDrive());
        ConnectionStatus first = ProtocolJson.Deserialize<ConnectionStatus>(wire);
        ConnectionStatus second = ProtocolJson.Deserialize<ConnectionStatus>(wire);
        Assert.NotSame(first, second);

        Assert.True(ApplyObservedStatus(ledger, book, Status(1, first)));
        book.RecordStatusCollectionFailed();

        // Wire-identical but separately decoded (list members like
        // Restrictions compare by reference under record equality): the
        // confirmation must see them as the same content.
        Assert.False(ApplyObservedStatus(ledger, book, Status(1, second), freshCollection: true));
        Assert.True(book.StatusEvidenceAvailable);
    }

    [Fact]
    public async Task WalkRetryRunsWhenTheReplacementWalkWasCancelledToo()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var firstToken = new CancellationTokenSource();
        using var replacementToken = new CancellationTokenSource();

        await runner.PollAsync(fake.Steps, firstToken.Token);                     // walk #1 hangs
        Task refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);   // joins walk #1
        firstToken.Cancel();

        // A replacement walk is latched by the timer — and then cancelled too.
        for (int tick = 0; tick < TrayPassRunner.StatusRefreshEveryPolls; tick++)
            await runner.PollAsync(fake.Steps, replacementToken.Token);
        Assert.Equal(2, fake.Count("status"));
        replacementToken.Cancel();

        fake.Gate("status").SetResult();
        await refresh;

        // Both walks delivered nothing: the refresh retries under its own
        // token instead of accepting a cancelled outcome as a collection.
        Assert.Equal(3, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public void ConflictHeadFollowsIdsAndTerminalHeadDropsResolvedRows()
    {
        static ConflictRecord Conflict(Guid id, ConflictResolution resolution = ConflictResolution.Unresolved) => new()
        {
            ConflictId = id,
            ItemId = id,
            Kind = ConflictKind.Content,
            DetectedAt = "2026-12-07T00:00:00Z",
            ResolutionState = resolution,
        };

        ConflictRecord unresolved = Conflict(DriveA);
        ConflictRecord other = Conflict(DriveB);
        var records = new List<ConflictRecord> { unresolved, other };

        // A resolution change updates the record in place, by id.
        ConflictRecord resolved = Conflict(DriveA, ConflictResolution.KeepBoth);
        TrayConflictRecords.ApplyHead(records, new[] { resolved }, terminal: false);
        Assert.Equal(2, records.Count);
        Assert.Equal(ConflictResolution.KeepBoth, records[0].ResolutionState);

        // A terminal head is the complete listing: records it did not carry
        // are gone, so no stale Resolve row survives.
        TrayConflictRecords.ApplyHead(records, new[] { resolved }, terminal: true);
        Assert.Single(records);
        Assert.Equal(resolved.ConflictId, records[0].ConflictId);
    }

    [Fact]
    public void OnlyAppliedAndConfirmingCollectionsSatisfyARunningRefresh()
    {
        var ledger = new TrayStatusLedger();
        var book = new TraySyncEvidenceBook();
        ConnectionStatus healthy = HealthyDrive();

        // A new sequence applies and certifies the rows.
        Assert.Equal(TrayStatusApplyOutcome.Applied, StatusOutcome(ledger, book, Status(1, healthy)).Outcome);
        Assert.True(book.StatusEvidenceAvailable);

        // A fresh same-sequence full collection confirms them (and restores
        // withdrawn evidence); an older answer certifies nothing.
        Assert.Equal(TrayStatusApplyOutcome.Confirmed, StatusOutcome(ledger, book, Status(1, healthy)).Outcome);
        Assert.Equal(TrayStatusApplyOutcome.Rejected, StatusOutcome(ledger, book, Status(0, healthy)).Outcome);
        Assert.True(book.StatusEvidenceAvailable);
    }

    [Fact]
    public async Task DeliveredReplyCountsEvenWhenTheTokenCancelsAfterIt()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var walkToken = new CancellationTokenSource();

        await runner.PollAsync(fake.Steps, walkToken.Token);                     // walk #1 hangs
        Task<TrayRefreshOutcome> refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);  // joins walk #1

        // The pipe reply lands and applies; hiding the panel cancels the token
        // right after. The collector's explicit outcome is delivery — the
        // token alone must not make it look uncollected.
        fake.Deliver("status");
        walkToken.Cancel();
        Assert.True((await refresh).StatusConfirmed);

        Assert.Equal(1, fake.Count("status"));
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task SlowStatusWalkNeverFreezesActivityPolling()
    {
        var fake = new FakePass();
        fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);

        // The refresh's status walk hangs on a slow get_status …
        Task<TrayRefreshOutcome> refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);
        Assert.False(refresh.IsCompleted);

        // … the display lane stays free: the timer's byte polling keeps
        // running instead of freezing behind the status wait.
        await runner.PollAsync(fake.Steps, CancellationToken.None);
        Assert.Contains("activity", fake.Calls);

        fake.Deliver("status");
        Assert.True((await refresh).StatusConfirmed);
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public async Task WalkLaneStaysOwnedAfterAnOutcomeRetry()
    {
        var fake = new FakePass();
        var firstGate = fake.Gate("status");
        var runner = new TrayPassRunner(() => fake.Cancelled);
        using var firstToken = new CancellationTokenSource();

        await runner.PollAsync(fake.Steps, firstToken.Token);                    // walk #1 (token A) hangs
        Task<TrayRefreshOutcome> refresh = runner.RefreshAsync(fake.Steps, CancellationToken.None);  // joins walk #1

        // Walk #1's token cancels before its reply, so it delivers nothing and
        // the refresh retries. The retry's own gate is armed before walk #1's
        // reply is released, so the retry walk hangs deterministically.
        firstToken.Cancel();
        fake.Rehang("status");
        firstGate.SetResult();
        for (int spin = 0; fake.Count("status") < 2 && spin < 1000; spin++) await Task.Yield();
        Assert.Equal(2, fake.Count("status"));

        // The retry walk is installed with its own live token, so the next due
        // timer tick still sees the lane owned: a stale token would let the
        // tick start a second walk over the running one.
        for (int i = 1; i < TrayPassRunner.StatusRefreshEveryPolls; i++)
            await runner.PollAsync(fake.Steps, CancellationToken.None);
        await runner.PollAsync(fake.Steps, CancellationToken.None);              // the due tick
        Assert.Equal(2, fake.Count("status"));

        fake.Deliver("status");
        Assert.True((await refresh).StatusConfirmed);
        Assert.Equal(1, fake.Count("reload"));
    }

    [Fact]
    public void PreviouslyTerminalHeadReopensPagingWithoutNewRecords()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, nextCursor: null, replace: true, Activity(ActA, 0), Activity(ActB, 0));
        Assert.Null(feed.Cursor);

        // The same ids with the continuation back is direct evidence of
        // another page even without a new record: the cursor resumes. (The
        // other flavour - the user exhausted a live continuation - is pinned
        // above: an unchanged listing there stays exhausted.)
        ApplyFirstPage(feed, rows, "p2", replace: false, Activity(ActA, 0), Activity(ActB, 0));
        Assert.Equal("p2", feed.Cursor);
    }

    [Fact]
    public void DiscontinuousNewHeadRestartsFromItsContinuation()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, "p2", replace: true, Activity(ActA, 0), Activity(ActB, 0));
        ApplyContinuation(feed, rows, "p3", Activity(ActC, 0), Activity(ActD, 0));

        // The listing shifted by more than a page: the fresh head shares
        // nothing with the loaded window, and keeping the tail cursor would
        // skip every intervening record.
        ApplyFirstPage(feed, rows, "p2b", replace: false, Activity(ActE, 0));

        Assert.Equal(new[] { ActE }, rows.Select(row => row.Record.ActivityId));
        Assert.Equal("p2b", feed.Cursor);
        Assert.False(feed.PagedBeyondFirst);

        // Paging from the fresh continuation closes the gap toward the older
        // content (already-shown rows dedupe on the way down).
        ApplyContinuation(feed, rows, "p3b", Activity(ActA, 5), Activity(ActB, 5));
        Assert.Equal(new[] { ActE, ActA, ActB }, rows.Select(row => row.Record.ActivityId));
        Assert.Equal("p3b", feed.Cursor);
    }

    [Fact]
    public void GrowthOverAPartlyEvictedHeadIsNotADiscontinuity()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ActivityRecord[] head = Batch(50);
        ActivityRecord[] second = Batch(50);
        ActivityRecord[] third = Batch(50);
        ActivityRecord[] fourth = Batch(50);
        ActivityRecord[] fifth = Batch(50);
        ApplyFirstPage(feed, rows, "p2", replace: true, head);
        ApplyContinuation(feed, rows, "p3", second);
        ApplyContinuation(feed, rows, "p4", third);
        ApplyContinuation(feed, rows, "p5", fourth);
        ApplyContinuation(feed, rows, "p6", fifth);
        Assert.Equal(TrayActivityFeed.MaxRetainedRows, rows.Count);
        Assert.DoesNotContain(rows, row => row.Record.ActivityId == head[0].ActivityId);

        // One genuinely new record on top of 49 old-head items is ordinary
        // growth over a partly-evicted head (the old-head items are the last
        // observed head even though the bound evicted their rows): the loaded
        // window survives and the tail cursor is not reset to page two.
        ActivityRecord[] grew = Batch(1).Concat(head.Take(49)).ToArray();
        ApplyFirstPage(feed, rows, "p2", replace: false, grew);

        Assert.Equal(grew[0].ActivityId, rows[0].Record.ActivityId);
        Assert.Contains(rows, row => row.Record.ActivityId == fifth[0].ActivityId);
        Assert.Equal("p6", feed.Cursor);
        Assert.True(feed.PagedBeyondFirst);
    }

    [Fact]
    public void ProbeLaneDefersToTheFedsOwnRequest()
    {
        var feed = new TrayActivityFeed();

        // While the user's Show-more continuation is in flight the probe lane
        // must not issue a competing probe: its result would supersede — and
        // void — the continuation (the VM's RefreshSyncReadiness guard reads
        // exactly this).
        long? continuation = feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        Assert.NotNull(continuation);
        Assert.True(feed.IsInFlight(DriveA, SessionGeneration));
        Assert.False(feed.IsInFlight(DriveB, SessionGeneration));

        feed.End(DriveA, SessionGeneration, continuation!.Value);
        Assert.False(feed.IsInFlight(DriveA, SessionGeneration));
    }

    // ── Secondary listing (conflicts) tail paging ───────────────────────

    [Fact]
    public void TailPagingKeepsAnUnchangedExhaustedListExhausted()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        paging.ApplyContinuation(new[] { ActC }, null);
        Assert.False(paging.HasMore);

        // A stable 51-conflict listing must not re-enable Show more on every
        // poll just because the head still carries a continuation …
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        Assert.False(paging.HasMore);
        Assert.Null(paging.Cursor);

        // … while genuine growth resumes paging.
        paging.ApplyHead(new[] { ActD, ActA }, "c2b");
        Assert.True(paging.HasMore);
        Assert.Equal("c2b", paging.Cursor);
    }

    [Fact]
    public void TailPagingRebasesOntoTheFreshContinuationWhenTheHeadIsDisjoint()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        paging.ApplyContinuation(new[] { ActC }, "c3");
        Assert.Equal("c3", paging.Cursor);

        // The listing shifted past the loaded window: the fresh head shares
        // nothing with it, and keeping the tail cursor would skip the unseen
        // conflicts in between.
        paging.ApplyHead(new[] { ActD, ActE }, "c2b");
        Assert.Equal("c2b", paging.Cursor);
    }

    [Fact]
    public void ConflictPagerReopensWhenATerminalHeadGainsAContinuation()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, null);           // terminal head: the complete listing
        Assert.False(paging.HasMore);

        // The same records with the continuation back is direct evidence of
        // another page even without one new id: Show more resumes. (The other
        // flavour — exhaustion the user reached by paging — is pinned above
        // and stays exhausted.)
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        Assert.True(paging.HasMore);
        Assert.Equal("c2", paging.Cursor);
    }

    [Fact]
    public void ConflictPagerHonorsTheCursorOfAnInitiallyEmptyHead()
    {
        var paging = new TrayTailPaging();
        // The first head is empty but carries a continuation: the supplied
        // cursor is honored even with no new id and no previous terminal head
        // — an initially empty listing can still page.
        paging.ApplyHead(Array.Empty<Guid>(), "c2");
        Assert.True(paging.HasMore);
        Assert.Equal("c2", paging.Cursor);
    }

    [Fact]
    public void EmptyNonterminalHeadAfterAnExhaustedListRebasesOnce()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        paging.ApplyContinuation(new[] { ActC }, null);         // the user paged to the end
        Assert.False(paging.HasMore);

        // The listing changed under the exhaustion: the head is now empty but
        // its continuation addresses unseen records, so Show more resumes …
        paging.ApplyHead(Array.Empty<Guid>(), "c2");
        Assert.True(paging.HasMore);
        Assert.Equal("c2", paging.Cursor);

        // … exactly once: an unchanged empty head does not rebase again, and
        // an unchanged listing stays exhausted (pinned above).
        paging.ApplyHead(Array.Empty<Guid>(), "c2");
        Assert.Equal("c2", paging.Cursor);
    }

    [Fact]
    public void EmptyNonterminalHeadAfterAnExhaustedListRebasesTheActivityFeedToo()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActE, 0));   // the user paged to the end
        Assert.Null(feed.Cursor);

        // The listing changed under the exhaustion: an empty head whose
        // continuation addresses unseen records resumes Show more.
        ApplyFirstPage(feed, rows, "p2b", replace: false);
        Assert.Equal("p2b", feed.Cursor);
        Assert.True(feed.HasMore);
    }

    [Fact]
    public void EmptyNonterminalHeadRebasesALiveTailOntoItsReplacementCursor()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        paging.ApplyContinuation(new[] { ActC }, "c3");         // a live page-three cursor
        Assert.Equal("c3", paging.Cursor);

        // The formerly nonempty head returns no rows with a different
        // continuation: neither growth nor overlap, but the listing changed —
        // keeping page three would skip the records reachable through the
        // replacement cursor.
        paging.ApplyHead(Array.Empty<Guid>(), "p9");
        Assert.Equal("p9", paging.Cursor);
    }

    [Fact]
    public void EmptyNonterminalHeadRebasesTheActivityFeedLiveTailToo()
    {
        var rows = new List<ActivityRow>();
        TrayActivityFeed feed = PagedFeed(rows);               // live page-three tail
        Assert.Equal("page-3", feed.Cursor);

        // The same transition on the activity feed: the cursor follows the
        // replacement instead of skipping what it addresses.
        ApplyFirstPage(feed, rows, "p9", replace: false);
        Assert.Equal("p9", feed.Cursor);
    }

    [Fact]
    public void EmptyHeadWithANewContinuationRebasesAfterExhaustion()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(Array.Empty<Guid>(), "p2");            // empty head, continuation p2
        paging.ApplyContinuation(new[] { ActA }, null);          // the user exhausts it
        Assert.False(paging.HasMore);

        // The next empty head advertises a different continuation: neither
        // growth nor a previously nonempty head, but the listing moved on …
        paging.ApplyHead(Array.Empty<Guid>(), "p9");
        Assert.True(paging.HasMore);
        Assert.Equal("p9", paging.Cursor);

        // … and an identical repeat preserves the exhaustion.
        paging.ApplyContinuation(new[] { ActB }, null);
        paging.ApplyHead(Array.Empty<Guid>(), "p9");
        Assert.False(paging.HasMore);
    }

    [Fact]
    public void EmptyHeadWithANewContinuationRebasesTheActivityFeedAfterExhaustion()
    {
        var rows = new List<ActivityRow>();
        var feed = new TrayActivityFeed();
        ApplyFirstPage(feed, rows, "p2", replace: true);
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActA, 0));   // the user exhausts it
        Assert.Null(feed.Cursor);

        // A different continuation on the next empty head resumes Show more …
        ApplyFirstPage(feed, rows, "p9", replace: false);
        Assert.Equal("p9", feed.Cursor);

        // … while an identical repeat preserves the exhaustion.
        ApplyContinuation(feed, rows, nextCursor: null, Activity(ActB, 0));
        ApplyFirstPage(feed, rows, "p9", replace: false);
        Assert.Null(feed.Cursor);
    }

    [Fact]
    public void RefreshedHeadCursorIsAdoptedUntilTheUserPages()
    {
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        Assert.Equal("c2", paging.Cursor);

        // The refreshed overlapping head carries a different continuation and
        // the user has not paged: the head's cursor is the live one, and Show
        // more must not send the obsolete page-three cursor.
        paging.ApplyHead(new[] { ActA, ActC }, "c9");
        Assert.Equal("c9", paging.Cursor);

        // Once the user has actually paged, the loaded tail keeps its cursor.
        paging.ApplyContinuation(new[] { ActD }, "c10");
        paging.ApplyHead(new[] { ActA, ActC }, "c11");
        Assert.Equal("c10", paging.Cursor);
    }

    [Fact]
    public void SupersededRequestEndsNeverReleaseTheSlot()
    {
        var feed = new TrayActivityFeed();
        long oldTicket = feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration)!.Value;
        long currentTicket = feed.TryBegin(TrayActivityRequest.Reload, DriveA, SessionGeneration)!.Value;

        // The old request's late end may not release the newer owner's ticket
        // (and may not dispatch its waiting refill) …
        Assert.False(feed.End(DriveA, SessionGeneration, oldTicket));
        Assert.True(feed.IsInFlight(DriveA, SessionGeneration));
        Assert.True(feed.End(DriveA, SessionGeneration, currentTicket));
        Assert.False(feed.IsInFlight(DriveA, SessionGeneration));

        // … and the request-error slots report their release the same way.
        var log = new TrayRequestErrorLog();
        TrayRequestStamp oldStamp = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        TrayRequestStamp currentStamp = log.BeginRequest(DriveA, TrayRequestKind.History, SessionGeneration);
        Assert.False(log.EndRequest(oldStamp));
        Assert.True(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));
        Assert.True(log.EndRequest(currentStamp));
        Assert.False(log.IsInFlight(DriveA, TrayRequestKind.History, SessionGeneration));
    }

    [Fact]
    public async Task ReplayOutcomeIsRetainedForTheIssuingReload()
    {
        using var issuing = new CancellationTokenSource();
        object reload = new();
        object poll = new();
        var slot = new TrayDeferredActivitySlot();
        var request = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2");
        slot.Store(DriveA, SessionGeneration, "c2", issuing.Token, reload);
        var replay = new TaskCompletionSource<TrayListOutcome>();
        slot.TrackReplay(request, replay.Task, reload);

        // The deferred operation owns its source: the replay links it with the
        // visibility current at the replay, and the issuing load's cancellation
        // flows into it.
        Assert.False(slot.IssuingToken.IsCancellationRequested);

        // Only the operation that issued the deferred request consumes its
        // replay; a poll's same-shaped head request never joins another
        // operation's replay.
        Assert.Same(replay.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, "c2"));
        Assert.Null(slot.JoinReplay(poll, DriveA, SessionGeneration, "c2"));
        Assert.Null(slot.JoinReplay(reload, DriveB, SessionGeneration, "c2"));
        Assert.Null(slot.JoinReplay(reload, DriveA, SessionGeneration, "c3"));

        // The reload consumes the retained result when assembling its report —
        // including one that already completed while it aggregated.
        replay.SetResult(TrayListOutcome.Accepted);
        Assert.Same(replay.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, "c2"));
        TrayListOutcome activity = await slot.JoinReplay(reload, DriveA, SessionGeneration, "c2")!;
        Assert.True(TrayReloadOutcome.Of(activity, TrayListOutcome.Accepted, TrayListOutcome.Accepted).Complete);

        // A deliberate supersession ends the retention.
        slot.Supersede();
        Assert.Null(slot.JoinReplay(reload, DriveA, SessionGeneration, "c2"));
    }

    [Fact]
    public void SupersedeCancelsTheDeferredOperationsOwnSource()
    {
        using var issuing = new CancellationTokenSource();
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2", issuing.Token);
        CancellationToken carried = slot.IssuingToken;
        Assert.False(carried.IsCancellationRequested);

        // The deferred operation owns its source until it is superseded:
        // switching selection cancels the replay still running for the old one
        // even after its load scope is long gone — a late failure can never
        // paint the new selection's surface.
        slot.Supersede();
        Assert.True(carried.IsCancellationRequested);

        // The issuing load's cancellation flows into the carried source too.
        using var secondIssuing = new CancellationTokenSource();
        slot.Store(DriveA, SessionGeneration, "c3", secondIssuing.Token);
        CancellationToken second = slot.IssuingToken;
        secondIssuing.Cancel();
        Assert.True(second.IsCancellationRequested);
    }

    [Fact]
    public void ASameOperationReStoreKeepsTheOwnerAliveAcrossStaleRetries()
    {
        object reload = new();
        using var issuing = new CancellationTokenSource();
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2", issuing.Token, reload);
        CancellationToken owner = slot.IssuingToken;

        // A stale-rejected replay re-stores its own request under the same
        // deferred operation: the owner it links its replacement to is reused
        // as-is. Cancelling it would cancel the source behind the
        // replacement's own token, and every later reopen would cancel before
        // sending the still-valid cursor.
        slot.Store(DriveA, SessionGeneration, "c2", owner, reload);
        Assert.Equal(owner, slot.IssuingToken);
        Assert.False(owner.IsCancellationRequested);
        using CancellationTokenSource replay = slot.LinkAttempt(CancellationToken.None);
        Assert.False(replay.IsCancellationRequested);

        // Only a real retirement cancels it — and the attempt running under it.
        slot.RetireRequest();
        Assert.True(owner.IsCancellationRequested);
        Assert.True(replay.IsCancellationRequested);
    }

    [Fact]
    public void ImmediateAndReopenedAttemptsShareTheOperationsCancellation()
    {
        using var issuing = new CancellationTokenSource();
        using var visibility = new CancellationTokenSource();
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2", issuing.Token);
        CancellationToken owner = slot.IssuingToken;

        // The immediate retry's attempt is the operation owner linked with the
        // attempt's own visibility — the same shape a reopened replay gets.
        using CancellationTokenSource attempt = slot.LinkAttempt(visibility.Token);
        Assert.False(attempt.IsCancellationRequested);

        // A hide cancels only the running attempt; the deferred operation
        // survives to be replayed on the next open.
        visibility.Cancel();
        Assert.True(attempt.IsCancellationRequested);
        Assert.False(owner.IsCancellationRequested);

        // A selection switch supersedes the operation itself and cancels the
        // attempt running under it — a poll's tray-lifetime token can never
        // keep the old drive's request owning the display lane.
        using CancellationTokenSource replacement = slot.LinkAttempt(CancellationToken.None);
        slot.Supersede();
        Assert.True(owner.IsCancellationRequested);
        Assert.True(replacement.IsCancellationRequested);
    }

    [Fact]
    public void AnothersRetryNeverDisplacesTheReloadsTrackedReplay()
    {
        object reload = new();
        var slot = new TrayDeferredActivitySlot();
        var head = new TrayDeferredActivityRequest(DriveA, SessionGeneration, null);
        var success = Task.FromResult(TrayListOutcome.Accepted);
        slot.TrackReplay(head, success, reload);

        // While the reload aggregates, a Show-more request needing its own
        // replay tracks it under its own (empty) operation: the reload's
        // already-successful replay stays consumable …
        var retry = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c5");
        slot.TrackReplay(retry, Task.FromResult(TrayListOutcome.Accepted), null);
        Assert.Same(success, slot.JoinReplay(reload, DriveA, SessionGeneration, null));

        // … and retiring one operation's outcome leaves the other's alone.
        slot.RetireOutcome(null);
        Assert.Same(success, slot.JoinReplay(reload, DriveA, SessionGeneration, null));
        slot.RetireOutcome(reload);
        Assert.Null(slot.JoinReplay(reload, DriveA, SessionGeneration, null));
    }

    [Fact]
    public void RetiringTheRequestKeepsTheOutcomeTheReloadIsConsuming()
    {
        object reload = new();
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2", operation: reload);
        var request = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2");
        var replay = new TaskCompletionSource<TrayListOutcome>();
        slot.TrackReplay(request, replay.Task, reload);

        // A reopen with nothing left to replay retires the request but keeps
        // the outcome the issuing reload is still aggregating …
        slot.RetireRequest();
        Assert.Null(slot.Current);
        Assert.Same(replay.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, "c2"));

        // … and only its consumption (or a real supersession) ends retention.
        slot.RetireOutcome(reload);
        Assert.Null(slot.JoinReplay(reload, DriveA, SessionGeneration, "c2"));
    }

    [Fact]
    public void NewerSameOperationAttemptReplacesTheTrackedReplay()
    {
        object reload = new();
        var slot = new TrayDeferredActivitySlot();
        var request = new TrayDeferredActivityRequest(DriveA, SessionGeneration, null);
        var first = new TaskCompletionSource<TrayListOutcome>();
        slot.TrackReplay(request, first.Task, reload);

        // The first attempt is cancelled and its replacement starts under the
        // same operation before the reload consumed anything: the recheck sees
        // the newer attempt, never the stale one's cancellation.
        var second = new TaskCompletionSource<TrayListOutcome>();
        slot.TrackReplay(request, second.Task, reload);
        Assert.Same(second.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, null));
        Assert.NotSame(first.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, null));
    }

    [Fact]
    public void DirectAdmissionConsumesTheMatchingHandoff()
    {
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2");
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);

        // The next open finds the slot free and admits the replay directly —
        // that admission serves the waiting work and consumes its marker …
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));

        // … so the failed replay's release finds nothing to re-send in a loop.
        Assert.False(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
    }

    [Fact]
    public void DeferredContinuationKeepsItsIssuingTokenAcrossHeadRefills()
    {
        using var issuing = new CancellationTokenSource();
        var slot = new TrayDeferredActivitySlot();
        slot.Store(DriveA, SessionGeneration, "c2", issuing.Token);

        // A head refill that may not displace the owed click also may not
        // displace the load token the click was issued under: the carried
        // source is alive and still follows the issuing load's cancellation.
        slot.Store(DriveA, SessionGeneration, cursor: null, CancellationToken.None);
        Assert.Equal("c2", slot.Current!.Value.Cursor);
        Assert.False(slot.IssuingToken.IsCancellationRequested);
        issuing.Cancel();
        Assert.True(slot.IssuingToken.IsCancellationRequested);
    }

    [Fact]
    public void RebasedCursorFollowsTheHeadUntilAPageActuallyLands()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // The user exhausts paging: the head is complete and the cursor runs out.
        ApplyFirstPage(feed, rows, "c9", replace: true, Activity(ActA, 0), Activity(ActC, 0));
        paging.ApplyHead(new[] { ActA, ActC }, "c9");
        ApplyContinuation(feed, rows, null, Activity(ActB, 0));
        paging.ApplyContinuation(new[] { ActB }, null);
        Assert.Null(feed.Cursor);
        Assert.Null(paging.Cursor);

        // Growth reopens paging with a fresh head cursor: Show more follows it
        // instead of sending the exhausted one.
        ApplyFirstPage(feed, rows, "c11", replace: false, Activity(ActA, 0), Activity(ActC, 0), Activity(ActD, 0));
        paging.ApplyHead(new[] { ActA, ActC, ActD }, "c11");
        Assert.Equal("c11", feed.Cursor);
        Assert.Equal("c11", paging.Cursor);

        // A follow-up head whose own continuation changed keeps following the
        // head — until a continuation actually lands …
        ApplyFirstPage(feed, rows, "c12", replace: false, Activity(ActA, 0), Activity(ActC, 0), Activity(ActD, 0), Activity(ActE, 0));
        paging.ApplyHead(new[] { ActA, ActC, ActD, ActE }, "c12");
        Assert.Equal("c12", feed.Cursor);
        Assert.Equal("c12", paging.Cursor);
        ApplyContinuation(feed, rows, "c13", Activity(ActB, 0));
        paging.ApplyContinuation(new[] { ActB }, "c13");
        Assert.Equal("c13", feed.Cursor);
        Assert.Equal("c13", paging.Cursor);

        // … after which the tail owns its cursor again: overlapping growth at
        // the head is already displayed and may never re-page the loaded rows.
        ApplyFirstPage(feed, rows, "c14", replace: false,
            Activity(ActA, 0), Activity(ActC, 0), Activity(ActD, 0), Activity(ActE, 0), Activity(ActF, 0));
        paging.ApplyHead(new[] { ActA, ActC, ActD, ActE, ActF }, "c14");
        Assert.Equal("c13", feed.Cursor);
        Assert.Equal("c13", paging.Cursor);
    }

    [Fact]
    public void ASlidHeadReopensAnExhaustedFeedOntoItsNewContinuation()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // Two pages exhaust the feed: the head and one continuation.
        ApplyFirstPage(feed, rows, "c2", replace: true, Activity(ActA, 0), Activity(ActB, 0));
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        ApplyContinuation(feed, rows, null, Activity(ActC, 0), Activity(ActD, 0));
        paging.ApplyContinuation(new[] { ActC, ActD }, null);
        Assert.Null(feed.Cursor);
        Assert.Null(paging.Cursor);

        // The original head's rows disappear and the former tail becomes the
        // new nonempty head with a fresh continuation — every head id was
        // already seen in the loaded pages, yet the feed must reopen onto that
        // continuation or the new records behind it are unreachable.
        ApplyFirstPage(feed, rows, "c9", replace: false, Activity(ActC, 0), Activity(ActD, 0));
        paging.ApplyHead(new[] { ActC, ActD }, "c9");
        Assert.Equal("c9", feed.Cursor);
        Assert.Equal("c9", paging.Cursor);

        // An actually unchanged head keeps an exhaustion the user reached by
        // paging closed.
        ApplyContinuation(feed, rows, null, Activity(ActE, 0));
        paging.ApplyContinuation(new[] { ActE }, null);
        Assert.Null(feed.Cursor);
        Assert.Null(paging.Cursor);
        ApplyFirstPage(feed, rows, "c9", replace: false, Activity(ActC, 0), Activity(ActD, 0));
        paging.ApplyHead(new[] { ActC, ActD }, "c9");
        Assert.Null(feed.Cursor);
        Assert.Null(paging.Cursor);
    }

    [Fact]
    public void ARebasedTraversalThatReachesItsEndPrunesObsoleteRows()
    {
        var feed = new TrayActivityFeed();
        List<ActivityRow> rows = new();

        // The listing: the head "cat.jpg"/"dog.jpg" and the tail "plan.md"/
        // "todo.md", then the feed is exhausted.
        ApplyFirstPage(feed, rows, "c2", replace: true,
            Activity(ActA, "photos/cat.jpg"), Activity(ActB, "photos/dog.jpg"));
        ApplyContinuation(feed, rows, null,
            Activity(ActC, "docs/plan.md"), Activity(ActD, "docs/todo.md"));
        Assert.Null(feed.Cursor);

        // The original head's rows disappear and the former tail becomes the
        // new head with a fresh continuation; following it to the end
        // reobserves only "report.md" beyond the head.
        ApplyFirstPage(feed, rows, "c9", replace: false,
            Activity(ActC, "docs/plan.md"), Activity(ActD, "docs/todo.md"));
        Assert.Equal("c9", feed.Cursor);
        ApplyContinuation(feed, rows, null, Activity(ActE, "docs/report.md"));

        // The rows the completed traversal never reobserved are gone — the
        // tray may not keep counting their transfers.
        Assert.Equal(
            new[] { "docs/plan.md", "docs/todo.md", "docs/report.md" },
            rows.Select(r => r.Record.ItemName));
    }

    [Fact]
    public void ARebasedConflictTraversalPrunesObsoleteResolveRows()
    {
        var records = new List<ConflictRecord>();
        var paging = new TrayTailPaging();

        // The listing: conflicts over "notes.txt" and "report.md" at the head,
        // "plan.md" and "todo.md" in the tail, then the feed is exhausted.
        ConflictRecord notes = Conflict(ConfA, "notes.txt");
        ConflictRecord report = Conflict(ConfB, "report.md");
        ConflictRecord plan = Conflict(ConfC, "plan.md");
        ConflictRecord todo = Conflict(ConfD, "docs/todo.md");
        TrayConflictRecords.ApplyHead(records, new[] { notes, report }, terminal: false);
        paging.ApplyHead(new[] { ConfA, ConfB }, "c2");
        TrayConflictRecords.ApplyContinuation(records, new[] { plan, todo });
        paging.ApplyContinuation(new[] { ConfC, ConfD }, null);

        // The head slides: "plan.md"/"todo.md" become the head with a fresh
        // continuation, and the traversal to its end reobserves only "memo.md".
        TrayConflictRecords.ApplyHead(records, new[] { plan, todo }, terminal: false);
        paging.ApplyHead(new[] { ConfC, ConfD }, "c9");
        ConflictRecord memo = Conflict(ConfE, "memo.md");
        TrayConflictRecords.ApplyContinuation(records, new[] { memo });
        if (paging.ApplyContinuation(new[] { ConfE }, null) is { } traversal)
            TrayConflictRecords.PruneTo(records, traversal);

        // The Resolve actions of the conflicts the completed traversal never
        // reobserved are gone with their records: only the current files'
        // actions remain.
        IReadOnlyList<TrayIssueRow> resolveRows = ConflictRows(records);
        Assert.Equal(
            new[] { "Conflict: \"plan.md\"", "Conflict: \"docs/todo.md\"", "Conflict: \"memo.md\"" },
            resolveRows.Select(r => r.Title));
        Assert.All(resolveRows, row => Assert.Equal("Resolve", row.ActionText));
    }

    [Fact]
    public void ASlidHeadFollowsItsOwnContinuationInsteadOfSkippingTheGap()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // A/B, C/D, E/F loaded with a live cursor past F.
        ApplyFirstPage(feed, rows, "c2", replace: true,
            Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"));
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        ApplyContinuation(feed, rows, "c3", Activity(ActC, "c.jpg"), Activity(ActD, "d.jpg"));
        paging.ApplyContinuation(new[] { ActC, ActD }, "c3");
        ApplyContinuation(feed, rows, "c4", Activity(ActE, "e.jpg"), Activity(ActF, "f.jpg"));
        paging.ApplyContinuation(new[] { ActE, ActF }, "c4");
        Assert.Equal("c4", feed.Cursor);
        Assert.Equal("c4", paging.Cursor);

        // The head slides entirely into the loaded window (C/D): its own
        // continuation addresses the record now listed between D and F, so
        // Show more must follow it instead of starting past F and skipping it.
        ApplyFirstPage(feed, rows, "c9", replace: false, Activity(ActC, "c.jpg"), Activity(ActD, "d.jpg"));
        paging.ApplyHead(new[] { ActC, ActD }, "c9");
        Assert.Equal("c9", feed.Cursor);
        Assert.Equal("c9", paging.Cursor);

        // Following it reaches the newly listed file — reachable only through
        // the replacement cursor — instead of skipping it.
        ApplyContinuation(feed, rows, "c10",
            Activity(ActE, "e.jpg"), Activity(ActG, "c2.jpg"), Activity(ActF, "f.jpg"));
        paging.ApplyContinuation(new[] { ActE, ActG, ActF }, "c10");
        Assert.Contains(rows, r => r.Record.ItemName == "c2.jpg");
    }

    [Fact]
    public void AForwardSlideOverlappingTheHeadStillFollowsItsContinuation()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // A/B, C/D, E/F loaded with a live cursor past F.
        ApplyFirstPage(feed, rows, "c2", replace: true,
            Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"));
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        ApplyContinuation(feed, rows, "c3", Activity(ActC, "c.jpg"), Activity(ActD, "d.jpg"));
        paging.ApplyContinuation(new[] { ActC, ActD }, "c3");
        ApplyContinuation(feed, rows, "c4", Activity(ActE, "e.jpg"), Activity(ActF, "f.jpg"));
        paging.ApplyContinuation(new[] { ActE, ActF }, "c4");
        Assert.Equal("c4", feed.Cursor);

        // The head slides forward past A — B/C overlaps the old head at B,
        // which is growth-like but a moved listing: its continuation addresses
        // the file now listed between C and F, so Show more follows it instead
        // of starting past F and skipping that file.
        ApplyFirstPage(feed, rows, "c9", replace: false,
            Activity(ActB, "b.jpg"), Activity(ActC, "c.jpg"));
        paging.ApplyHead(new[] { ActB, ActC }, "c9");
        Assert.Equal("c9", feed.Cursor);
        Assert.Equal("c9", paging.Cursor);

        ApplyContinuation(feed, rows, "c10",
            Activity(ActH, "b2.jpg"), Activity(ActE, "e.jpg"), Activity(ActF, "f.jpg"));
        paging.ApplyContinuation(new[] { ActH, ActE, ActF }, "c10");
        Assert.Contains(rows, r => r.Record.ItemName == "b2.jpg");
    }

    [Fact]
    public void ASuccessiveHeadBeforeShowMoreReplacesTheTraversalBase()
    {
        var feed = new TrayActivityFeed();
        List<ActivityRow> rows = new();

        // Head "cat.jpg"/"dog.jpg", tail "plan.md"/"todo.md", exhausted.
        ApplyFirstPage(feed, rows, "c2", replace: true,
            Activity(ActA, "photos/cat.jpg"), Activity(ActB, "photos/dog.jpg"));
        ApplyContinuation(feed, rows, null,
            Activity(ActC, "docs/plan.md"), Activity(ActD, "docs/todo.md"));

        // The former tail becomes the head; before Show more, another head
        // replaces it ("todo.md"/"memo.md"). The replaced head's rows belong
        // to the replaced base, not the traversal that follows the new one.
        ApplyFirstPage(feed, rows, "c9", replace: false,
            Activity(ActC, "docs/plan.md"), Activity(ActD, "docs/todo.md"));
        Assert.Equal("c9", feed.Cursor);
        ApplyFirstPage(feed, rows, "c10", replace: false,
            Activity(ActD, "docs/todo.md"), Activity(ActE, "docs/memo.md"));
        Assert.Equal("c10", feed.Cursor);

        // The traversal to its end is the completed listing: "plan.md" was
        // only in the replaced head and is gone from the display — no stale
        // transfer row for it.
        ApplyContinuation(feed, rows, null, Activity(ActF, "docs/report.md"));
        Assert.Equal(
            new[] { "docs/todo.md", "docs/memo.md", "docs/report.md" },
            rows.Select(r => r.Record.ItemName));
    }

    [Fact]
    public void ASuccessiveConflictHeadPrunesTheReplacedHeadResolveRows()
    {
        var records = new List<ConflictRecord>();
        var paging = new TrayTailPaging();

        // Head "notes.txt"/"report.md", tail "plan.md"/"todo.md", exhausted.
        ConflictRecord notes = Conflict(ConfA, "notes.txt");
        ConflictRecord report = Conflict(ConfB, "report.md");
        ConflictRecord plan = Conflict(ConfC, "plan.md");
        ConflictRecord todo = Conflict(ConfD, "docs/todo.md");
        ConflictRecord memo = Conflict(ConfE, "docs/memo.md");
        TrayConflictRecords.ApplyHead(records, new[] { notes, report }, terminal: false);
        paging.ApplyHead(new[] { ConfA, ConfB }, "c2");
        TrayConflictRecords.ApplyContinuation(records, new[] { plan, todo });
        paging.ApplyContinuation(new[] { ConfC, ConfD }, null);

        // The former tail becomes the head; before Show more another head
        // replaces it ("docs/todo.md"/"docs/memo.md").
        TrayConflictRecords.ApplyHead(records, new[] { plan, todo }, terminal: false);
        paging.ApplyHead(new[] { ConfC, ConfD }, "c9");
        TrayConflictRecords.ApplyHead(records, new[] { todo, memo }, terminal: false);
        paging.ApplyHead(new[] { ConfD, ConfE }, "c10");

        // The completed listing's Resolve rows are exactly the current files:
        // the replaced head's "plan.md" is gone with its Resolve action.
        ConflictRecord summary = Conflict(ConfF, "summary.md");
        TrayConflictRecords.ApplyContinuation(records, new[] { summary });
        if (paging.ApplyContinuation(new[] { ConfF }, null) is { } traversal)
            TrayConflictRecords.PruneTo(records, traversal);
        IReadOnlyList<TrayIssueRow> resolveRows = ConflictRows(records);
        Assert.Equal(
            new[] { "Conflict: \"docs/todo.md\"", "Conflict: \"docs/memo.md\"", "Conflict: \"summary.md\"" },
            resolveRows.Select(r => r.Title));
        Assert.All(resolveRows, row => Assert.Equal("Resolve", row.ActionText));
    }

    [Fact]
    public void SwitchingSelectionsCancelsOnlyThePreviousSelectionsDisplayWork()
    {
        var work = new TraySelectionWork();
        using var pass = new CancellationTokenSource();
        using CancellationTokenSource driveA = work.Link(pass.Token);
        CancellationToken accountWideWalk = pass.Token;

        // Switching to drive B cancels A's delayed display work — its polled
        // head and refills — and nothing else.
        work.Switch();
        Assert.True(driveA.IsCancellationRequested);
        Assert.False(accountWideWalk.IsCancellationRequested);

        // The next selection starts uncancelled and dies with its own switch.
        using CancellationTokenSource driveB = work.Link(pass.Token);
        Assert.False(driveB.IsCancellationRequested);
        work.Switch();
        Assert.True(driveB.IsCancellationRequested);
    }

    [Fact]
    public async Task SwitchingDrivesFreesTheRefreshWaitingBehindADelayedHead()
    {
        var work = new TraySelectionWork();
        var runner = new TrayPassRunner(() => false);
        var headGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reloads = 0;
        int selectionRevision = 0;

        TrayPassSteps Steps() => new()
        {
            IsCancelled = () => false,
            SessionGeneration = 1,
            RefreshActivity = async token =>
            {
                // Drive A's polled head hangs on the provider; it runs under
                // the selection's own cancellation, like the tray wires it.
                using var attempt = work.Link(token);
                try
                {
                    await headGate.Task.WaitAsync(attempt.Token);
                }
                catch (OperationCanceledException)
                {
                }
            },
            CollectStatus = _ => Task.FromResult(true),
            // The account-wide readiness probes take their own tokens and hit
            // a genuinely slow drive — they are delayed, not substituted away.
            ProbeReadiness = _ => probeGate.Task,
            ReloadSelection = _ =>
            {
                reloads++;
                return Task.FromResult(TrayReloadOutcome.Of(
                    TrayListOutcome.Accepted, TrayListOutcome.Accepted, TrayListOutcome.Accepted));
            },
            // The reload belongs to the selection the pass was issued for,
            // checked against the live revision like the tray wires it.
            SelectionCurrent = () =>
            {
                int issued = selectionRevision;
                return issued == selectionRevision;
            },
        };

        // The poll's delayed head owns the display lane and its delayed probe
        // runs on the probe lane.
        int pollRevision = selectionRevision;
        TrayPassSteps PollSteps() => new()
        {
            IsCancelled = () => false,
            SessionGeneration = 1,
            RefreshActivity = Steps().RefreshActivity,
            CollectStatus = _ => Task.FromResult(true),
            ProbeReadiness = _ => probeGate.Task,
            ReloadSelection = _ => Task.FromResult(TrayReloadOutcome.Nothing),
            SelectionCurrent = () => pollRevision == selectionRevision,
        };
        _ = runner.PollAsync(PollSteps, CancellationToken.None);
        await Task.Yield();

        // The user switches to drive B and asks for an explicit refresh: A's
        // head is cancelled, and the reload runs even though the account-wide
        // probe is still delayed — the probes hold no display reservation.
        work.Switch();
        selectionRevision++;
        int refreshRevision = selectionRevision;
        TrayPassSteps RefreshSteps() => new()
        {
            IsCancelled = () => false,
            SessionGeneration = 1,
            RefreshActivity = _ => Task.CompletedTask,
            CollectStatus = _ => Task.FromResult(true),
            ProbeReadiness = _ => probeGate.Task,
            ReloadSelection = _ =>
            {
                reloads++;
                return Task.FromResult(TrayReloadOutcome.Of(
                    TrayListOutcome.Accepted, TrayListOutcome.Accepted, TrayListOutcome.Accepted));
            },
            SelectionCurrent = () => refreshRevision == selectionRevision,
        };
        Task<TrayRefreshOutcome> refresh = runner.RefreshAsync(RefreshSteps, CancellationToken.None);
        TrayRefreshOutcome outcome = await refresh.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(outcome.StatusConfirmed);
        Assert.Equal(1, reloads);
        // The account-wide probe is delayed on its own lane while the reload
        // already finished on the display lane.
        Assert.False(probeGate.Task.IsCompleted);
        Assert.True(runner.IsProbePassRunning);

        // The delayed probe finishes on its own lane afterwards.
        probeGate.SetResult();
        await runner.ProbePass.WaitAsync(TimeSpan.FromSeconds(20));
    }

    [Fact]
    public async Task ARefusedAdmissionNeverDisplacesTheRunningReplacement()
    {
        object reload = new();
        var slot = new TrayDeferredActivitySlot();
        var request = new TrayDeferredActivityRequest(DriveA, SessionGeneration, null);
        var replacement = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        slot.TrackReplay(request, replacement.Task, reload);

        // The outer retry's second attempt is refused admission — the
        // replacement owns the request slot — and completes as Skipped: an
        // attempt that never ran may not displace the replacement running in
        // its place …
        slot.TrackReplay(request, Task.FromResult(TrayListOutcome.Skipped), reload);
        Assert.Same(replacement.Task, slot.JoinReplay(reload, DriveA, SessionGeneration, null));

        // … so the report reads the replacement's real outcome, never the
        // refused attempt's Skipped.
        replacement.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted, await slot.JoinReplay(reload, DriveA, SessionGeneration, null)!);
    }

    [Fact]
    public async Task ACompletedFailureIsNeverServedToALaterClicksDispatch()
    {
        var slot = new TrayDeferredActivitySlot();
        var request = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2");

        // Polls and Show-more clicks share the empty operation: a completed
        // failure for "c2" is retained for the report but is never a dispatch
        // target — a later click needing the same refill sends its own
        // replacement instead of receiving the previous click's outcome.
        slot.TrackReplay(request, Task.FromResult(TrayListOutcome.Failed), null);
        Assert.Null(slot.JoinRunningReplay(null, DriveA, SessionGeneration, "c2"));
        Assert.Equal(TrayListOutcome.Failed, await slot.JoinReplay(null, DriveA, SessionGeneration, "c2")!);

        // A running replacement for the exact request IS the dispatch target.
        var running = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        slot.TrackReplay(request, running.Task, null);
        Assert.Same(running.Task, slot.JoinRunningReplay(null, DriveA, SessionGeneration, "c2"));
    }

    [Fact]
    public async Task TheReleasedReplayIsTheOutcomeNotASecondAdmission()
    {
        var slot = new TrayDeferredActivitySlot();

        // A refill is refused admission while the request slot is busy and
        // records its hand-off …
        slot.Store(DriveA, SessionGeneration, null);
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);

        // … the release dispatches it, and that exact task is handed back to
        // the releasing attempt (TrayViewModel.ActivityDispatch): the retry
        // joins it — one path starts the replacement and retains its task —
        // instead of racing it with a second admission.
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        var dispatched = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        slot.TrackReplay(new TrayDeferredActivityRequest(DriveA, SessionGeneration, null), dispatched.Task, null);
        Task<TrayListOutcome>? released = slot.JoinRunningReplay(null, DriveA, SessionGeneration, null);
        Assert.Same(dispatched.Task, released);

        // The retry awaits exactly that task: its outcome is this list's
        // outcome, and the report reads the replacement's success.
        dispatched.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted, await released!);
    }

    [Fact]
    public async Task AMixedHandoffCreditsEachRequestItsOwnReplay()
    {
        object click = new();
        var slot = new TrayDeferredActivitySlot();

        // A failed head refill is owed while a Show-more continuation runs;
        // reopening queues the head on the continuation's slot and the
        // release dispatches the owed head.
        var head = new TrayDeferredActivityRequest(DriveA, SessionGeneration, null, click);
        var headReplay = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var released = new TrayDispatchedReplay(head, click, Attempt: 1, headReplay.Task);

        // The head's replay settles the head request — never the click's
        // continuation, whose cursor differs (and a foreign operation's task
        // settles nothing here at all).
        Assert.Same(headReplay.Task,
            TrayDeferredActivitySlot.OwnDispatch(released, click, DriveA, SessionGeneration, null));
        Assert.Null(TrayDeferredActivitySlot.OwnDispatch(released, click, DriveA, SessionGeneration, "c2"));
        Assert.Null(TrayDeferredActivitySlot.OwnDispatch(released, new object(), DriveA, SessionGeneration, null));

        // The click's retry waits for the head's slot to free, revalidates
        // its cursor and dispatches its own owed continuation — whose result
        // is the click's outcome, not the head's.
        headReplay.SetResult(TrayListOutcome.Accepted);
        await released.Replay;
        var owed = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var continuation = new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2", click);
        slot.TrackReplay(continuation, owed.Task, click);
        Assert.Same(owed.Task, slot.JoinRunningReplay(click, DriveA, SessionGeneration, "c2"));
        owed.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted,
            await slot.JoinReplay(click, DriveA, SessionGeneration, "c2")!);
        Assert.Null(slot.JoinRunningReplay(click, DriveA, SessionGeneration, "c2"));
    }

    [Fact]
    public async Task AHiddenContinuationSendsNothingUntilTheReopen()
    {
        object click = new();
        var feed = new TrayActivityFeed();
        List<ActivityRow> rows = new();
        var slot = new TrayDeferredActivitySlot();
        var work = new TraySelectionWork();
        var sent = new List<TrayDeferredActivityRequest>();
        bool visible = true;
        long selection = 1;
        var visibility = new CancellationTokenSource();
        var headReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);

        // The transport the loader drives: every request the retry flow
        // dispatches is captured here and answered only by its own reply.
        var c2Reply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add(request);
            return request.Cursor is null ? headReply.Task : c2Reply.Task;
        }
        TrayRetryView View() => new(
            () => false,
            () => feed.Cursor,
            () => visible,
            () => selection,
            () => visibility.Token);

        // The head is owed and the click's Show-more continuation ("c2") is
        // in flight — its own feed ticket holds the slot.
        ApplyFirstPage(feed, rows, "c2", replace: true, Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"));
        slot.Store(DriveA, SessionGeneration, null, operation: click);
        long? ticket = feed.TryBegin(TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        Assert.NotNull(ticket);
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);

        // The real release dispatches the owed head through the production
        // replay dispatch — captured at the transport — and that replay is
        // foreign to the click's continuation.
        Assert.True(feed.End(DriveA, SessionGeneration, ticket!.Value));
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        TrayDispatchedReplay released = TrayRetryFlow.DispatchReplay(slot, work, slot.Current!.Value, visibility.Token, Send);
        TrayDeferredActivityRequest headRequest = Assert.Single(sent);
        Assert.Null(headRequest.Cursor);
        Assert.Null(TrayDeferredActivitySlot.OwnDispatch(released, click, DriveA, SessionGeneration, "c2", attempt: 0));
        sent.Clear();

        // The click's retry runs the production flow and waits on the foreign
        // head replay; the panel hides during that wait — zero replacement
        // sends while hidden, the request stays owed and no file appears.
        Task<TrayListOutcome> retry = TrayRetryFlow.RetryAsync(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2", click),
            CancellationToken.None, attempt: 0, released, View(), Send);
        visible = false;
        visibility.Cancel();
        visibility = new CancellationTokenSource();
        headReply.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Deferred, await retry);
        Assert.Empty(sent);
        Assert.DoesNotContain(rows, r => r.Record.ItemName == "d.jpg");
        Assert.True(slot.Current!.Value.Matches(DriveA, SessionGeneration, "c2"));

        // The panel reopens and the production reopen path — the exact one the
        // view model runs — dispatches exactly one replacement: a missing or
        // duplicated dispatch fails the count, and no row appears before the
        // captured c2 reply carries the file.
        visible = true;
        TrayDispatchedReplay? reopened = TrayRetryFlow.ReopenActivity(slot, work,
            selectionDirty: false, DriveA, SessionGeneration, historyLoaded: true,
            (_, _) => false, visibility.Token, Send, out TrayReopenPlan plan);
        Assert.Equal(TrayReopenAction.ReplayActivity, plan.Action);
        Assert.NotNull(reopened);
        TrayDeferredActivityRequest replacement = Assert.Single(sent);
        Assert.Equal("c2", replacement.Cursor);
        Assert.DoesNotContain(rows, r => r.Record.ItemName == "d.jpg");
        ApplyContinuation(feed, rows, null, Activity(ActD, "d.jpg"), Activity(ActB, "b.jpg"));
        c2Reply.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted, await reopened!.Value.Replay);
        Assert.Equal(1, rows.Count(r => r.Record.ItemName == "d.jpg"));
    }

    [Fact]
    public async Task ASelectionSwitchToBAndBackRetiresTheWaiterWithoutNewSends()
    {
        var work = new TraySelectionWork();
        var slot = new TrayDeferredActivitySlot();
        object opA = new();
        object opB = new();
        object opA2 = new();
        object foreignOp = new();
        var sent = new List<TrayDeferredActivityRequest>();
        var held = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken observed = default;
        long selection = 1;
        Guid selected = DriveA;

        // The transport holds the foreign hand-off's attempt at the sender,
        // under the attempt's own cancellation.
        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add(request);
            observed = attemptToken;
            return held.Task;
        }
        TrayRetryView View() => new(
            () => selected != DriveA,
            () => "c2",
            () => true,
            () => selection,
            () => CancellationToken.None);

        // A's owed continuation under owner A, and a foreign hand-off — the
        // owed head behind it — dispatched and held at the sender.
        slot.Store(DriveA, SessionGeneration, "c2", CancellationToken.None, opA);
        CancellationToken ownerA = slot.IssuingToken;
        long retryAttempt = slot.NextDispatchAttempt();
        TrayDispatchedReplay foreign = TrayRetryFlow.DispatchReplay(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, null, foreignOp), CancellationToken.None, Send);
        Assert.Single(sent);

        // The retry runs the production flow and waits on that foreign replay.
        Task<TrayListOutcome> waiter = TrayRetryFlow.RetryAsync(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, "c2", opA),
            CancellationToken.None, retryAttempt, foreign, View(), Send);

        // The selected identity switches A -> B -> A without hiding, the same
        // cursor reproduced: the intermediate B request belongs to B, and the
        // returning A runs under a distinct owner.
        work.Switch();
        selection++;
        selected = DriveB;
        slot.Store(DriveB, SessionGeneration, "c2", CancellationToken.None, opB);
        work.Switch();
        selection++;
        selected = DriveA;
        slot.Store(DriveA, SessionGeneration, "c2", CancellationToken.None, opA2);
        CancellationToken ownerA2 = slot.IssuingToken;
        Assert.NotEqual(ownerA, ownerA2);

        // Releasing the foreign replay settles it — its attempt was cancelled
        // at the sender by the switches — and the waiter's post-wait ownership
        // check defers instead of sending: one request, never a second.
        held.SetResult(TrayListOutcome.Accepted);
        Assert.True(observed.IsCancellationRequested);
        Assert.Equal(TrayListOutcome.Deferred, await waiter);
        Assert.Single(sent);
    }

    [Fact]
    public async Task ACyclicHandoffNeverAwaitsItselfAndTheRefreshCompletes()
    {
        var slot = new TrayDeferredActivitySlot();
        var work = new TraySelectionWork();
        object refresh = new();
        var sent = new List<TrayDeferredActivityRequest>();
        Task<TrayListOutcome>? innerRetry = null;

        // The transport: the replay's own response is stale-rejected — after
        // its task was tracked — so the loader's retry runs under this very
        // dispatch attempt and looks up its own operation/cursor.
        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add(request);
            if (sent.Count > 1) return Task.FromResult(TrayListOutcome.Accepted);
            return RetryAfterTrack(request, attempt);
        }

        async Task<TrayListOutcome> RetryAfterTrack(TrayDeferredActivityRequest request, long attempt)
        {
            await Task.Yield();
            innerRetry = TrayRetryFlow.RetryAsync(slot, work, request,
                CancellationToken.None, attempt, releasedReplay: null,
                new TrayRetryView(() => false, () => null, () => true, () => 1, () => CancellationToken.None),
                Send);
            return await innerRetry;
        }

        slot.Store(DriveA, SessionGeneration, null, CancellationToken.None, refresh);
        TrayDispatchedReplay replay = TrayRetryFlow.DispatchReplay(slot, work, slot.Current!.Value, CancellationToken.None, Send);

        // Without the dispatch-attempt identity the inner retry joins its own
        // tracked task and the refresh deadlocks with no timeout to break it.
        Task finished = await Task.WhenAny(replay.Replay, Task.Delay(TimeSpan.FromSeconds(20)));
        Assert.Same(replay.Replay, finished);
        Assert.Equal(TrayListOutcome.Accepted, await replay.Replay);
        Assert.NotNull(innerRetry);
        // The self-join was refused and one replacement was dispatched in its
        // place — two requests, never a third.
        Assert.Equal(2, sent.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("c2")]
    public async Task AFinishedOwnReleaseReplayIsConsumedBeforeTheCursorCheck(string? cursor)
    {
        object click = new();
        var feed = new TrayActivityFeed();
        List<ActivityRow> rows = new();
        var slot = new TrayDeferredActivitySlot();
        var work = new TraySelectionWork();
        var sent = new List<TrayDeferredActivityRequest>();
        var ownReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);

        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add(request);
            return ownReply.Task;
        }

        // The owed request — the head or the click's Show-more continuation —
        // is dispatched as its own release's exact replacement through the
        // production replay dispatch.
        ApplyFirstPage(feed, rows, "c2", replace: true, Activity(ActA, "a.jpg"));
        long originalAttempt = slot.NextDispatchAttempt();
        slot.Store(DriveA, SessionGeneration, cursor, operation: click);
        long? ticket = feed.TryBegin(
            cursor is null ? TrayActivityRequest.PollRefresh : TrayActivityRequest.Continuation, DriveA, SessionGeneration);
        Assert.NotNull(ticket);
        slot.Blocked(TrayRequestKind.Activity, DriveA, SessionGeneration);
        Assert.True(feed.End(DriveA, SessionGeneration, ticket!.Value));
        Assert.True(slot.TakeHandoff(TrayRequestKind.Activity, DriveA, SessionGeneration));
        TrayDispatchedReplay own = TrayRetryFlow.DispatchReplay(slot, work, slot.Current!.Value, CancellationToken.None, Send);
        Assert.Single(sent);

        // The replacement lands before the retry resumes: its page applies and
        // the accepted request retires.
        if (cursor is null) ApplyFirstPage(feed, rows, null, replace: true, Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"));
        else ApplyContinuation(feed, rows, null, Activity(ActD, "d.jpg"));
        slot.Accept(DriveA, SessionGeneration, cursor);
        ownReply.SetResult(TrayListOutcome.Accepted);

        // The matching dispatch is consumed before any cursor-eligibility
        // check or a new store: the retry reports the success instead of
        // "cancelled", the accepted request stays retired — never re-owed to
        // the next reopen — and nothing is resent.
        Task<TrayListOutcome> retry = TrayRetryFlow.RetryAsync(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, cursor, click),
            CancellationToken.None, originalAttempt, own,
            new TrayRetryView(() => false, () => feed.Cursor, () => true, () => 1, () => CancellationToken.None),
            Send);
        Assert.Equal(TrayListOutcome.Accepted, await retry);
        Assert.Null(slot.Current);
        Assert.Single(sent);

        // The reopen has nothing to resend: zero sends.
        TrayDispatchedReplay? reopened = TrayRetryFlow.ReopenActivity(slot, work,
            selectionDirty: false, DriveA, SessionGeneration, historyLoaded: true,
            (_, _) => false, CancellationToken.None, Send, out TrayReopenPlan plan);
        Assert.Null(reopened);
        Assert.Equal(TrayReopenAction.Nothing, plan.Action);
        Assert.Single(sent);
    }

    [Fact]
    public async Task ALaterClickNeverConsumesAnOlderRetainedReplayOutcome()
    {
        var slot = new TrayDeferredActivitySlot();
        var work = new TraySelectionWork();
        object click = new();
        var sent = new List<TrayDeferredActivityRequest>();
        var firstReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);

        // The transport: each dispatch is answered by its own reply.
        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add(request);
            return sent.Count == 1 ? firstReply.Task : secondReply.Task;
        }
        TrayRetryView view = new(() => false, () => "c2", () => true, () => 1, () => CancellationToken.None);

        // The first click's replacement fails and its outcome is retained for
        // the issuing reload's report.
        slot.Store(DriveA, SessionGeneration, "c2", CancellationToken.None, click);
        TrayDeferredActivityRequest request = slot.Current!.Value;
        TrayDispatchedReplay first = TrayRetryFlow.DispatchReplay(slot, work, request, CancellationToken.None, Send);
        firstReply.SetResult(TrayListOutcome.Failed);
        Assert.Equal(TrayListOutcome.Failed, await first.Replay);

        // A later click for the same request starts under its own dispatch
        // attempt — what LoadActivityPageAsync allocates when the request
        // starts. The retained failure is never served to it in place of its
        // own outcome: it sends its own owed replacement.
        long laterClick = slot.NextDispatchAttempt();
        Task<TrayListOutcome> retry = TrayRetryFlow.RetryAsync(slot, work, request,
            CancellationToken.None, laterClick, releasedReplay: null, view, Send);
        TrayDeferredActivityRequest replacement = sent[1];
        Assert.Equal("c2", replacement.Cursor);
        secondReply.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted, await retry);
        Assert.Equal(2, sent.Count);
    }

    [Fact]
    public async Task APollReleaseAndARefreshReleaseCrossWithoutDeadlock()
    {
        var slot = new TrayDeferredActivitySlot();
        var work = new TraySelectionWork();
        object poll = new();
        object refresh = new();
        var sent = new List<(object? Operation, TrayDeferredActivityRequest Request)>();
        var refreshReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pollReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thirdReply = new TaskCompletionSource<TrayListOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);

        // The transport counts every send with its issuing operation.
        Task<TrayListOutcome> Send(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken)
        {
            sent.Add((request.Operation, request));
            return sent.Count switch
            {
                1 => refreshReply.Task,
                2 => pollReply.Task,
                _ => thirdReply.Task,
            };
        }
        TrayRetryView view = new(() => false, () => null, () => true, () => 1, () => CancellationToken.None);

        // The Refresh head is owed; the poll's release dispatches the Refresh
        // replacement first.
        slot.Store(DriveA, SessionGeneration, null, CancellationToken.None, refresh);
        long pollAttempt = slot.NextDispatchAttempt();
        TrayDispatchedReplay refreshReplay = TrayRetryFlow.DispatchReplay(slot, work, slot.Current!.Value, CancellationToken.None, Send);
        Assert.Null(refreshReplay.Request.Cursor);

        // The poll's retry runs through the production flow: the Refresh
        // replay is its own release's hand-off but a foreign request — it
        // waits on it, and the poll stores its own head meanwhile.
        Task<TrayListOutcome> pollRetry = TrayRetryFlow.RetryAsync(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, null, poll),
            CancellationToken.None, pollAttempt, refreshReplay, view, Send);

        // The Refresh replacement is rejected in turn and releases the poll
        // head — the cross hand-off — before its own retry runs.
        TrayDispatchedReplay pollReplay = TrayRetryFlow.DispatchReplay(slot, work, slot.Current!.Value, CancellationToken.None, Send);
        Task<TrayListOutcome> refreshRetry = TrayRetryFlow.RetryAsync(slot, work,
            new TrayDeferredActivityRequest(DriveA, SessionGeneration, null, refresh),
            CancellationToken.None, refreshReplay.Attempt, pollReplay, view, Send);

        // Every settle lands: the refresh completes — its replay never awaits
        // the very run waiting on it — the poll consumes its own replacement,
        // and exactly one request went out per dispatch.
        refreshReply.SetResult(TrayListOutcome.Accepted);
        pollReply.SetResult(TrayListOutcome.Accepted);
        thirdReply.SetResult(TrayListOutcome.Accepted);
        Assert.Equal(TrayListOutcome.Accepted, await refreshRetry);
        Assert.Equal(TrayListOutcome.Accepted, await pollRetry);
        Assert.Equal(3, sent.Count);
        Assert.Equal(2, sent.Count(s => ReferenceEquals(s.Operation, refresh)));
        Assert.Single(sent, s => ReferenceEquals(s.Operation, poll));
    }

    [Fact]
    public void TraversalMetadataStaysBoundedAcrossChangingHeads()
    {
        var feed = new TrayActivityFeed();
        List<ActivityRow> rows = new();

        // Fill the retention window first: head 50 plus three pages of 50.
        ApplyFirstPage(feed, rows, "c1", replace: true, Named(0, 50));
        ApplyContinuation(feed, rows, "c2", Named(50, 50));
        ApplyContinuation(feed, rows, "c3", Named(100, 50));
        ApplyContinuation(feed, rows, "c4", Named(150, 50));
        Assert.Equal(TrayActivityFeed.MaxRetainedRows, rows.Count);

        // Rebase onto an overlapping head: the retained rows it does not
        // reobserve — known filenames like "f000.jpg" — go at risk, and only
        // those retained rows are tracked.
        ApplyFirstPage(feed, rows, "h1", replace: false, Named(100, 50));
        Assert.Equal(150, feed.AwaitingReobservation);
        Assert.Contains(rows, r => r.Record.ItemName == "f000.jpg");

        // Eviction past the window bound removes the metadata with the rows.
        ApplyContinuation(feed, rows, "c5", Named(200, 50));
        Assert.Equal(100, feed.AwaitingReobservation);
        ApplyContinuation(feed, rows, "c6", Named(250, 50));
        Assert.Equal(50, feed.AwaitingReobservation);

        // Ending the traversal prunes the obsolete rows and their metadata.
        ApplyContinuation(feed, rows, null, Named(300, 50));
        Assert.Equal(0, feed.AwaitingReobservation);
        Assert.DoesNotContain(rows, r => r.Record.ItemName == "f000.jpg");
        Assert.Equal(200, rows.Count);
    }

    [Fact]
    public void ATerminalHeadPrunesSeenIdsForLaterPaging()
    {
        var paging = new TrayTailPaging();

        // E is listed at the head with A …
        paging.ApplyHead(new[] { ConfE, ConfA }, "c1");

        // … then a terminal head drops it: the complete listing is B/C and
        // the seen set is that listing, not everything ever observed.
        paging.ApplyHead(new[] { ConfB, ConfC }, null);

        // An empty head opens a live continuation …
        paging.ApplyHead(Array.Empty<Guid>(), "c9");
        Assert.Null(paging.ApplyContinuation(new[] { ConfD }, "c10"));

        // … and reintroducing the pruned E shares nothing displayed: it is a
        // discontinuity to page through, not an overlap over rows that are
        // gone — the cursor follows its continuation.
        paging.ApplyHead(new[] { ConfE, ConfG }, "c11");
        Assert.Equal("c11", paging.Cursor);
    }

    [Fact]
    public void ACompletedTraversalPrunesSeenIdsForLaterPaging()
    {
        var paging = new TrayTailPaging();

        // E is listed in an earlier base and stays retained …
        paging.ApplyHead(new[] { ConfE, ConfA }, "c1");
        Assert.Null(paging.ApplyContinuation(new[] { ConfB }, "c2"));

        // … a later base's traversal completes without it: the caller prunes
        // E and the seen set must lose it too.
        paging.ApplyHead(new[] { ConfA, ConfB }, "c3");
        Assert.NotNull(paging.ApplyContinuation(new[] { ConfC }, null));

        // An empty head opens a live continuation …
        paging.ApplyHead(Array.Empty<Guid>(), "c9");
        Assert.Null(paging.ApplyContinuation(new[] { ConfD }, "c10"));

        // … and reintroducing E is a discontinuity: the cursor follows its
        // continuation instead of reading the pruned record as overlap.
        paging.ApplyHead(new[] { ConfE, ConfG }, "c11");
        Assert.Equal("c11", paging.Cursor);
    }

    [Fact]
    public void OrderedHeadBoundarySeparatesSlidesFromGrowth()
    {
        // X/A/B prepended onto an intact head is growth: the tail cursor stays.
        var paging = new TrayTailPaging();
        paging.ApplyHead(new[] { ConfA, ConfB }, "c2");
        paging.ApplyContinuation(new[] { ConfC, ConfD }, "c3");
        paging.ApplyContinuation(new[] { ConfE, ConfF }, "c4");
        paging.ApplyHead(new[] { ConfG, ConfA, ConfB }, "c9");
        Assert.Equal("c4", paging.Cursor);

        // B/C — the head slid past A into the tail — follows its continuation.
        paging.ApplyHead(new[] { ConfB, ConfC }, "c10");
        Assert.Equal("c10", paging.Cursor);

        // Removing B makes A/C the head: the same forward slide past the old
        // head's end, and it follows too even though A looks like growth.
        paging.Reset();
        paging.ApplyHead(new[] { ConfA, ConfB }, "c2");
        paging.ApplyContinuation(new[] { ConfC, ConfD }, "c3");
        paging.ApplyContinuation(new[] { ConfE, ConfF }, "c4");
        paging.ApplyHead(new[] { ConfA, ConfC }, "c9");
        Assert.Equal("c9", paging.Cursor);
    }

    [Fact]
    public void ADropOfTheEarlierHeadMemberRebasesOntoTheFreshContinuation()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // A/B head, C/D and E/F tail loaded, live cursor past F.
        ApplyFirstPage(feed, rows, "c2", replace: true, Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"));
        paging.ApplyHead(new[] { ActA, ActB }, "c2");
        ApplyContinuation(feed, rows, "c3", Activity(ActC, "c.jpg"), Activity(ActD, "d.jpg"));
        paging.ApplyContinuation(new[] { ActC, ActD }, "c3");
        ApplyContinuation(feed, rows, "c4", Activity(ActE, "e.jpg"), Activity(ActF, "f.jpg"));
        paging.ApplyContinuation(new[] { ActE, ActF }, "c4");

        // Removing A while prepending X produces X/B: B is retained from the
        // previous head but the earlier member is gone — a replacement, not
        // the prepend that truncates the old head's suffix at the row bound.
        ApplyFirstPage(feed, rows, "c9", replace: false, Activity(ActG, "x.jpg"), Activity(ActB, "b.jpg"));
        paging.ApplyHead(new[] { ActG, ActB }, "c9");
        Assert.Equal("c9", feed.Cursor);
        Assert.Equal("c9", paging.Cursor);

        // Following it reaches the file listed between B and the old tail,
        // and the dropped "a.jpg" is gone from the display (and the conflict
        // ids the traversal never reobserved are gone with it) at the end.
        ApplyContinuation(feed, rows, null,
            Activity(ActH, "b2.jpg"), Activity(ActC, "c.jpg"), Activity(ActD, "d.jpg"),
            Activity(ActE, "e.jpg"), Activity(ActF, "f.jpg"));
        IReadOnlyCollection<Guid>? traversal = paging.ApplyContinuation(
            new[] { ActH, ActC, ActD, ActE, ActF }, null);
        Assert.NotNull(traversal);
        Assert.DoesNotContain(traversal!, (Guid id) => id == ActA);
        Assert.Contains(rows, r => r.Record.ItemName == "b2.jpg");
        Assert.DoesNotContain(rows, r => r.Record.ItemName == "a.jpg");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARemovedDriveNeverStarvesTheRestOfTheProbePass(bool removedDriveFails)
    {
        var book = new TraySyncEvidenceBook();
        book.RecordStatusApplied();
        var removedReply = new TaskCompletionSource<ListActivityResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sent = new List<Guid>();
        bool aConfigured = true;

        Task<ListActivityResult> Send(Guid connectionId, ListActivityRequest request, CancellationToken token)
        {
            sent.Add(connectionId);
            return connectionId == DriveA ? removedReply.Task : Task.FromResult(new ListActivityResult());
        }

        Task pass = TraySyncReadiness.ProbePassAsync(
            new[] { DriveA, DriveB },
            _ => false,
            id => id != DriveA || aConfigured,
            () => true,
            SessionGeneration,
            book,
            Send,
            CancellationToken.None);
        Assert.Equal(new[] { DriveA }, sent);

        // A is removed while its probe is pending. Its reply — a page or a
        // failure — is dropped and the pass still probes the configured drive,
        // so its evidence can never keep the stale badge.
        aConfigured = false;
        if (removedDriveFails) removedReply.SetException(new InvalidOperationException("drive gone"));
        else removedReply.SetResult(new ListActivityResult());
        await pass;
        Assert.Equal(new[] { DriveA, DriveB }, sent);
    }

    [Fact]
    public async Task ABusyTickProbesTheFreeDriveAndAWorkReplyWithdrawsTheBadge()
    {
        // A's real feed ticket is held: its display request is in flight.
        var feed = new TrayActivityFeed();
        Assert.NotNull(feed.TryBegin(TrayActivityRequest.PollRefresh, DriveA, SessionGeneration));

        // The display request is held on the head gate; the probe lane runs to
        // completion on the first tick and is free at the measured one.
        var headGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runner = new TrayPassRunner(() => false);
        var sent = new List<(Guid ConnectionId, ListActivityRequest Request)>();

        // One evidence state: it produces the green badge and the reply
        // withdraws it in that very state.
        var connections = new[] { CaughtUpDrive(DriveA), CaughtUpDrive(DriveB) };
        var ledger = new TrayStatusLedger();
        Assert.True(ledger.TryApply(TrayStatusLedger.FromGetStatus(Status(1, connections))));
        var book = new TraySyncEvidenceBook();
        book.RecordStatusApplied();
        foreach (Guid drive in new[] { DriveA, DriveB })
            book.RecordProbe(new TrayActivityProbe(drive, SessionGeneration, hasItems: false, hasMore: false),
                book.Epoch, book.IssueProbeTicket(drive));
        Assert.True(TraySyncReadiness.IsAllSynced(connections, Snapshot(book, ledger)));

        // The transport: the B work page is returned only for the B probe DTO,
        // and the production pass records the reply as the drive's evidence.
        Task<ListActivityResult> Send(Guid connectionId, ListActivityRequest request, CancellationToken token)
        {
            sent.Add((connectionId, request));
            return Task.FromResult(request.ConnectionId == DriveB
                ? new ListActivityResult
                {
                    Items = new[] { Activity(ActB, "b.jpg", connectionId: DriveB) },
                    NextCursor = null,
                }
                : new ListActivityResult());
        }

        // The display pass is started and held; its own probe pass finishes
        // immediately so the probe lane is free when the tick arrives.
        TrayPassSteps HeldSteps() => new()
        {
            IsCancelled = () => false,
            SessionGeneration = 1,
            RefreshActivity = _ => headGate.Task,
            CollectStatus = _ => Task.FromResult(true),
            ProbeReadiness = _ => Task.CompletedTask,
            ReloadSelection = _ => Task.FromResult(TrayReloadOutcome.Nothing),
            SelectionCurrent = () => true,
        };
        _ = runner.PollAsync(HeldSteps, CancellationToken.None);
        await runner.ProbePass;
        Assert.True(runner.IsPassRunning);
        Assert.False(runner.IsProbePassRunning);

        // The measured tick lands on the already-busy display lane and probes
        // through the production pass: exactly one actual request — B's
        // bounded probe — and none for A's held feed.
        bool badgeWithdrawn = false;
        TrayPassSteps ProbingSteps() => new()
        {
            IsCancelled = () => false,
            SessionGeneration = 1,
            RefreshActivity = _ => headGate.Task,
            CollectStatus = _ => Task.FromResult(true),
            ProbeReadiness = token => TraySyncReadiness.ProbePassAsync(
                new[] { DriveA, DriveB },
                id => feed.IsInFlight(id, SessionGeneration),
                _ => true,
                () => true,
                SessionGeneration,
                book,
                Send,
                token,
                onSettled: () => badgeWithdrawn = !TraySyncReadiness.IsAllSynced(connections, Snapshot(book, ledger))),
            ReloadSelection = _ => Task.FromResult(TrayReloadOutcome.Nothing),
            SelectionCurrent = () => true,
        };
        Task tick = runner.PollAsync(ProbingSteps, CancellationToken.None);
        var (connectionId, request) = Assert.Single(sent);
        Assert.Equal(DriveB, connectionId);
        Assert.Equal(DriveB, request.ConnectionId);
        Assert.Equal(1, request.Limit);
        Assert.Null(request.Cursor);
        await runner.ProbePass;
        Assert.True(tick.IsCompleted);
        Assert.True(runner.IsPassRunning);

        // The badge withdrawal is observed through the settlement callback
        // before A's held display request is released.
        Assert.True(badgeWithdrawn);
        headGate.SetResult();
        Assert.False(TraySyncReadiness.IsAllSynced(connections, Snapshot(book, ledger)));
    }

    [Fact]
    public void AnInteriorHeadDeletionRebasesOntoTheFreshContinuation()
    {
        var feed = new TrayActivityFeed();
        var paging = new TrayTailPaging();
        List<ActivityRow> rows = new();

        // A/B/C head, D/E tail loaded, live cursor past E.
        ApplyFirstPage(feed, rows, "c2", replace: true,
            Activity(ActA, "a.jpg"), Activity(ActB, "b.jpg"), Activity(ActC, "c.jpg"));
        paging.ApplyHead(new[] { ActA, ActB, ActC }, "c2");
        ApplyContinuation(feed, rows, "c3", Activity(ActD, "d.jpg"), Activity(ActE, "e.jpg"));
        paging.ApplyContinuation(new[] { ActD, ActE }, "c3");

        // Removing the interior B while prepending X produces X/A/C: the
        // first id survives and the last is an old head member, yet the
        // window moved down past the deletion.
        ApplyFirstPage(feed, rows, "c9", replace: false,
            Activity(ActF, "x.jpg"), Activity(ActA, "a.jpg"), Activity(ActC, "c.jpg"));
        paging.ApplyHead(new[] { ActF, ActA, ActC }, "c9");
        Assert.Equal("c9", feed.Cursor);
        Assert.Equal("c9", paging.Cursor);

        // Following it reaches the gap file; at the traversal's end the
        // deleted interior row and its conflict id are gone.
        ApplyContinuation(feed, rows, null,
            Activity(ActG, "b2.jpg"), Activity(ActD, "d.jpg"), Activity(ActE, "e.jpg"));
        IReadOnlyCollection<Guid>? traversal = paging.ApplyContinuation(new[] { ActG, ActD, ActE }, null);
        Assert.NotNull(traversal);
        Assert.Contains(rows, r => r.Record.ItemName == "b2.jpg");
        Assert.DoesNotContain(rows, r => r.Record.ItemName == "b.jpg");
        Assert.DoesNotContain(traversal!, (Guid id) => id == ActB);
    }

    [Fact]
    public void BothHeadChangesKeepTheGapResolveAndDropTheDeletedTarget()
    {
        // Scenario (1): A/B -> X/B — dropping the earlier a.jpg while
        // prepending x.jpg. Scenario (2): A/B/C -> X/A/C — the interior
        // b.jpg deleted while the later c.jpg stays. Both moved the window
        // down; both must keep the gap Resolve row — title, action, connection
        // and exact conflict id together — and drop the deleted target's
        // action entirely.
        foreach (bool interiorDeletion in new[] { false, true })
        {
            var records = new List<ConflictRecord>();
            var paging = new TrayTailPaging();
            var items = Enumerable.Range(0, 8)
                .Select(i => Guid.Parse($"0d000000-0000-4000-8000-{i + 100000000000:D12}"))
                .ToList();

            // Named conflicts with item ids distinct from their conflict ids.
            ConflictRecord a = Conflict(ConfA, "a.jpg", items[0]);
            ConflictRecord b = Conflict(ConfB, "b.jpg", items[1]);
            ConflictRecord c = Conflict(ConfC, "c.jpg", items[2]);
            ConflictRecord d = Conflict(ConfD, "d.jpg", items[3]);
            ConflictRecord e = Conflict(ConfE, "e.jpg", items[4]);
            ConflictRecord x = Conflict(ConfF, "x.jpg", items[5]);
            ConflictRecord gap = Conflict(ConfG, "b2.jpg", items[6]);

            // The scenario's head, d/e tail, live cursor past E.
            ConflictRecord[] initial = interiorDeletion ? new[] { a, b, c } : new[] { a, b };
            TrayConflictRecords.ApplyHead(records, initial, terminal: false);
            paging.ApplyHead(initial.Select(r => r.ConflictId).ToArray(), "c2");
            TrayConflictRecords.ApplyContinuation(records, new[] { d, e });
            paging.ApplyContinuation(new[] { ConfD, ConfE }, "c3");

            ConflictRecord dropped = interiorDeletion ? b : a;
            ConflictRecord[] head = interiorDeletion ? new[] { x, a, c } : new[] { x, b };
            TrayConflictRecords.ApplyHead(records, head, terminal: false);
            paging.ApplyHead(head.Select(r => r.ConflictId).ToArray(), "c9");
            Assert.Equal("c9", paging.Cursor);

            // The traversal to its end keeps the gap conflict and drops the
            // deleted one with its Resolve action.
            TrayConflictRecords.ApplyContinuation(records, new[] { gap, d, e });
            if (paging.ApplyContinuation(new[] { ConfG, ConfD, ConfE }, null) is { } traversal)
                TrayConflictRecords.PruneTo(records, traversal);
            Assert.Contains(records, r => r.ConflictId == ConfG);
            Assert.DoesNotContain(records, r => r.ConflictId == dropped.ConflictId);
            Assert.All(records, r => Assert.NotEqual(r.ConflictId, r.ItemId));

            // The projected row matches on every part together — a correct
            // label on the wrong target fails.
            IReadOnlyList<TrayIssueRow> rows = ConflictRows(records);
            TrayIssueRow gapRow = Assert.Single(rows, r => r.Title == "Conflict: \"b2.jpg\"");
            Assert.Equal("Resolve", gapRow.ActionText);
            Assert.Equal(DriveA, gapRow.ConnectionId);
            Assert.Equal(ConfG, gapRow.ConflictId);
            Assert.DoesNotContain(rows, r => r.ConflictId == dropped.ConflictId);
        }
    }
}
