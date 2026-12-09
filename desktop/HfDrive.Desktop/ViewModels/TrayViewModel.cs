using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HfDrive.Desktop.Services;
using HfDrive.Protocol;
using Microsoft.UI.Dispatching;

namespace HfDrive.Desktop.ViewModels;

/// <summary>Which explicit surface the tray panel currently shows.</summary>
public enum TrayPanelState
{
    /// <summary>No accepted status of the live session yet.</summary>
    Loading,
    /// <summary>The provider session is not connected.</summary>
    Disconnected,
    /// <summary>The live session reports zero configured connections.</summary>
    NeedsSetup,
    /// <summary>A configured account with at least one connection.</summary>
    Ready,
    /// <summary>The session is connected but the data is unavailable.</summary>
    Unavailable,
}

/// <summary>One activity row (real files/folders currently syncing).</summary>
public sealed class TrayActivityRow
{
    public TrayActivityRow(ActivityRecord record) => Record = record;

    public ActivityRecord Record { get; }

    public string ItemName => Record.ItemName;

    public string PhaseText => (Record.Direction, Record.Phase) switch
    {
        (_, ActivityPhase.Completed) => "Completed",
        (_, ActivityPhase.Failed) => "Failed",
        (_, ActivityPhase.Conflict) => "Needs attention",
        (ActivityDirection.Metadata, _) => "Updating folder",
        (ActivityDirection.Download, _) => "Downloading",
        (ActivityDirection.Upload, ActivityPhase.Observed) => "Change detected",
        (ActivityDirection.Upload, ActivityPhase.Snapshot) => "Preparing a copy",
        (ActivityDirection.Upload, ActivityPhase.Uploading) => "Uploading",
        (ActivityDirection.Upload, ActivityPhase.Publishing) => "Publishing",
        _ => Record.Phase.ToString(),
    };

    public bool HasTotal => Record.BytesTotal.HasValue;

    public bool IsActive => Record.Phase is not (ActivityPhase.Completed or ActivityPhase.Failed);

    /// <summary>
    /// Durable bytes of the total, plus — for an upload still moving payloads —
    /// the live send estimate as forward progress that is explicitly not
    /// uploaded yet (see <see cref="TrayActivityProgress"/>).
    /// </summary>
    public string ProgressText => TrayActivityProgress.Text(
        Record.BytesCompleted, Record.BytesTotal, Record.SendProgressBytes, ConnectionViewModel.FormatBytes);

    public string? ErrorText => Record.LastError is { } error
        ? $"{error.Code}: {error.Message}"
        : null;
}

/// <summary>One committed history entry for the tray panel.</summary>
public sealed class TrayHistoryRow
{
    public TrayHistoryRow(HistoryRecord record) => Record = record;

    public HistoryRecord Record { get; }

    public string SummaryText
    {
        get
        {
            if (Record.Changes.Count == 0)
            {
                return "Committed (no item changes recorded)";
            }

            string first = Describe(Record.Changes[0]);
            return Record.Changes.Count == 1
                ? first
                : $"{first} · and {Record.Changes.Count - 1} more";
        }
    }

    public string TimeText => Record.CreatedAt;

    public string CommitText => $"Commit {Record.CommitId.ToString()[..8]}";

    public string MetaText => $"{TimeText} · {CommitText}";

    private static string Describe(HistoryChange change) => change.Kind switch
    {
        HistoryChangeKind.Create => $"Added \"{change.Name}\"",
        HistoryChangeKind.Content => $"Changed \"{change.Name}\"",
        HistoryChangeKind.Location => $"Moved \"{change.Name}\"",
        HistoryChangeKind.Delete => $"Deleted \"{change.Name}\"",
        _ => $"\"{change.Name}\"",
    };
}

/// <summary>
/// Tray-panel projection of the single provider session: current account and
/// connection status, real in-flight activity (<c>list_activity</c>), paginated
/// committed history and recorded conflicts. Every value comes from an observed
/// provider response; nothing here is fabricated and no mutation runs without a
/// user command. Stale responses are rejected by session generation and the
/// selected connection.
/// </summary>
public sealed partial class TrayViewModel : ObservableObject, IDisposable
{
    /// <summary>Feature name the provider advertises for <c>list_activity</c>.</summary>
    public const string ListActivityFeature = "list_activity";

    /// <summary>
    /// Feature name the provider advertises when it can report the live send
    /// estimate on opted-in <c>list_activity</c> pages.
    /// </summary>
    public const string SendProgressFeature = "activity_send_progress";

    /// <summary>Page size for every tray listing request.</summary>
    private const int PageSize = 50;

    private readonly ProviderSession _session;
    private readonly DispatcherQueue _dispatcher = DispatcherQueue.GetForCurrentThread();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly TrayStatusLedger _status = new();

    /// <summary>Readiness evidence (probes + status freshness) shared by every pass.</summary>
    private readonly TraySyncEvidenceBook _evidence = new();

    /// <summary>Activity list paging and request serialization.</summary>
    private readonly TrayActivityFeed _activity = new();

    /// <summary>Serializes the poll/refresh passes and decouples the status walk.</summary>
    private readonly TrayPassRunner _passes;

    private readonly HashSet<Guid> _historySeen = new();
    private readonly List<ConflictRecord> _conflictRecords = new();

    /// <summary>
    /// Latest failed listing request per connection and kind; cleared only by
    /// the matching fresh accepted success (see <see cref="TrayRequestErrorLog"/>).
    /// </summary>
    private readonly TrayRequestErrorLog _requestErrors = new();

    /// <summary>
    /// Selection/generation whose first activity page has been accepted, or
    /// null while the current selection's activity state is still unknown.
    /// </summary>
    private (Guid ConnectionId, long Generation)? _activityAcceptedFor;

    private TrayLoadScope? _loadScope;
    private long _statusGeneration = -1;
    private string? _historyCursor;

    /// <summary>Cursor/overlap bookkeeping for the conflicts listing.</summary>
    private readonly TrayTailPaging _conflicts = new();
    private readonly TraySelectionWork _selectionWork = new();

    private bool _historyLoaded;
    private bool _disposed;
    private bool _selectionDirty;

    /// <summary>
    /// The activity request deferred while hidden (its shape and cursor
    /// included) so reopening replays the exact request instead of losing a
    /// Show-more click. Stored before any run-or-defer branch and retained
    /// until that exact request is accepted or deliberately superseded: a
    /// replay the next hide cancels must still be waiting on the reopen after
    /// it. See <see cref="TrayDeferredActivitySlot"/>.
    /// </summary>
    private readonly TrayDeferredActivitySlot _pending = new();

    /// <summary>Cancels automatic passes when the panel hides (cancel-only, like the lifetime).</summary>
    private CancellationTokenSource _visible = new();

    /// <summary>True when the selected connection carries an informational note.</summary>
    public bool HasConnectionNote => SelectedConnection?.NoteText is not null;

    /// <summary>Connection id behind the current <see cref="SelectedConnection"/>, so a
    /// status revision that rebuilds the same connection's row is never
    /// mistaken for the user changing selection.
    /// </summary>
    private Guid? _selectedConnectionId;

    public TrayViewModel(ProviderSession session)
    {
        _session = session;
        _passes = new TrayPassRunner(() => _disposed);
        _session.StateChanged += OnSessionChanged;
        _session.StatusChanged += OnStatusChanged;
        ApplySessionState();
    }

    // ── Panel surface state ──────────────────────────────────────────────

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLoadingView), nameof(IsDisconnectedView), nameof(IsNeedsSetupView),
        nameof(IsReadyView), nameof(IsUnavailableView))]
    public partial TrayPanelState PanelState { get; set; } = TrayPanelState.Loading;

    public bool IsLoadingView => PanelState == TrayPanelState.Loading;
    public bool IsDisconnectedView => PanelState == TrayPanelState.Disconnected;
    public bool IsNeedsSetupView => PanelState == TrayPanelState.NeedsSetup;
    public bool IsReadyView => PanelState == TrayPanelState.Ready;
    public bool IsUnavailableView => PanelState == TrayPanelState.Unavailable;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWarningText))]
    public partial string? WarningText { get; set; }

    public bool HasWarningText => !string.IsNullOrWhiteSpace(WarningText);

    // ── Account avatar (display identity only; never a credential) ──────

    /// <summary>
    /// Validated avatar URI of the current signed-in account, or null while
    /// loading, signed out, or when the profile carries no usable URI. The
    /// panel renders CatchingHuggy as the fallback for every null. The URI
    /// comes from the provider's verified userinfo avatar and is fetched
    /// anonymously by the image loader: no bearer credential is ever attached
    /// to it.
    /// </summary>
    [ObservableProperty]
    public partial Uri? AvatarUri { get; set; }

    /// <summary>Account key the current <see cref="AvatarUri"/> belongs to.</summary>
    private string? _avatarAccountKey;

    /// <summary>
    /// Accessible name of the account avatar; follows account changes so a
    /// screen reader never attributes the picture to the wrong person.
    /// </summary>
    public string AvatarAutomationName => _status.Account is { State: AuthenticationState.SignedIn, Profile: { } profile }
        ? $"Signed-in account picture for {profile.Namespace}"
        : "Signed-in account picture";

    [ObservableProperty]
    public partial string DisconnectedText { get; set; } = "The tray panel is not connected to the HF Drive provider.";

    [ObservableProperty]
    public partial bool IsFeatureUnavailable { get; set; }

    [ObservableProperty]
    public partial string FeatureUnavailableText { get; set; } = string.Empty;

    // ── Activity tab selection (view state only; no provider mutation) ────

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSyncingTabSelected), nameof(IsHistoryTabSelected))]
    public partial TrayActivityTab SelectedActivityTab { get; set; } = TrayActivityTab.Syncing;

    public bool IsSyncingTabSelected
    {
        get => SelectedActivityTab == TrayActivityTab.Syncing;
        set => SelectedActivityTab = TrayActivityTabSelection.ApplyChecked(
            SelectedActivityTab, TrayActivityTab.Syncing, value);
    }

    public bool IsHistoryTabSelected
    {
        get => SelectedActivityTab == TrayActivityTab.History;
        set => SelectedActivityTab = TrayActivityTabSelection.ApplyChecked(
            SelectedActivityTab, TrayActivityTab.History, value);
    }

    // ── All-synced state (the only state that may celebrate) ─────────────

    /// <summary>
    /// True only when the live session has accepted status showing at least one
    /// configured connection, the account is signed in, every connection has an
    /// applied baseline that its observed commit already matches (an
    /// initialized-but-quiet connection with no observed commit is reconciled
    /// at its applied commit), is
    /// <see cref="ConnectionState.UpToDate"/> with a healthy capability state
    /// and zero pending/dirty/conflict counts, and every configured connection
    /// has current, empty <c>list_activity</c> evidence. The connection's own
    /// <c>PublishedCommit</c> is this device's last publication and is never
    /// required to match: a read-only drive or a device caught up with another
    /// device's commit is up to date without publishing. Unknown, stale,
    /// paused, failed, disconnected and no-drive states are never "all synced".
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AllSyncedText), nameof(IsActivityStatusVisible))]
    public partial bool IsAllSynced { get; set; }

    public string AllSyncedText => IsAllSynced
        ? "Everything is up to date"
        : string.Empty;

    /// <summary>Hide the ordinary empty-queue text while the green all-synced
    /// confirmation is shown; blocked or unknown states keep their real text.</summary>
    public bool IsActivityStatusVisible => !IsAllSynced;

    /// <summary>
    /// First reason the celebration is withheld (diagnostics only); null while
    /// the account is genuinely up to date.
    /// </summary>
    public TrayReadinessFailure? ReadinessFailure { get; private set; }

    // ── Connections ─────────────────────────────────────────────────────

    public ObservableCollection<TrayConnectionRow> Connections { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasConnectionSelector))]
    [NotifyPropertyChangedFor(nameof(HasConnectionControls))]
    public partial TrayConnectionRow? SelectedConnection { get; set; }

    public bool HasConnectionSelector => Connections.Count > 1;

    /// <summary>True while either the folder selector or the connection note
    /// shows: the row container collapses entirely when neither is needed, so
    /// it never reserves empty layout space.</summary>
    public bool HasConnectionControls => HasConnectionSelector || HasConnectionNote;

    // ── Activity (files/folders currently syncing) ───────────────────────

    public ObservableCollection<TrayActivityRow> ActivityItems { get; } = new();

    [ObservableProperty]
    public partial string ActivityStateText { get; set; } = "Loading…";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreActivityCommand))]
    public partial bool IsActivityLoading { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreActivityCommand))]
    public partial bool HasMoreActivity { get; set; }

    // ── History (real committed commits) ─────────────────────────────────

    public ObservableCollection<TrayHistoryRow> HistoryItems { get; } = new();

    [ObservableProperty]
    public partial string HistoryStateText { get; set; } = "Loading…";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreHistoryCommand))]
    public partial bool IsHistoryLoading { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreHistoryCommand))]
    public partial bool HasMoreHistory { get; set; }

    // ── Issues (top service banner + file issues in Syncing now) ─────────

    public ObservableCollection<TrayIssueRow> FileIssueItems { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasConnectionIssue))]
    public partial TrayIssueRow? ConnectionIssue { get; set; }

    [ObservableProperty]
    public partial string ConnectionIssueTitle { get; set; } = string.Empty;

    public bool HasConnectionIssue => ConnectionIssue is not null;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreIssuesCommand))]
    public partial bool IsIssuesLoading { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreIssuesCommand))]
    public partial bool HasMoreIssues { get; set; }

    // ── Pause / resume (real provider mutations) ─────────────────────────

    [ObservableProperty]
    public partial bool IsCommandBusy { get; set; }

    [ObservableProperty]
    public partial string PauseResumeText { get; set; } = "Pause syncing";

    [ObservableProperty]
    public partial string? LastActionText { get; set; }

    /// <summary>True when the provider advertises the activity feature.</summary>
    public bool HasListActivityFeature =>
        _session.Hello?.SupportedFeatures?.Contains(ListActivityFeature, StringComparer.Ordinal) == true;

    /// <summary>
    /// True when the provider advertises the live send estimate. The opt-in
    /// flag is sent only then: a pre-feature provider's strict decoder must
    /// never see the member at all.
    /// </summary>
    public bool HasSendProgressFeature =>
        _session.Hello?.SupportedFeatures?.Contains(SendProgressFeature, StringComparer.Ordinal) == true;

    /// <summary>Most recently accepted account status of the live session.</summary>
    public AccountStatus? CurrentAccount => _status.Account;

    // ── Session/status plumbing ─────────────────────────────────────────

    private void OnSessionChanged(object? sender, EventArgs args) =>
        _dispatcher.TryEnqueue(() => { if (!_disposed) ApplySessionState(); });

    private void OnStatusChanged(long generation, StatusChangedEvent status) =>
        _dispatcher.TryEnqueue(() =>
        {
            if (_disposed) return;
            // A live event is a status observation like a walk: its settle
            // takes the newest place in the freshness ordering.
            ApplyStatus(generation, status, freshCollection: false, _evidence.BeginStatusWalk());
        });

    /// <summary>
    /// The live session has accepted no status for too long while the panel was
    /// open: report the status as unavailable instead of loading forever. A
    /// later accepted status restores the real state.
    /// </summary>
    public void MarkStatusUnavailable()
    {
        if (_disposed || _status.HasStatus || _session.State != ProviderConnectionState.Ready) return;
        PanelState = TrayPanelState.Unavailable;
    }

    /// <summary>Mirrors the session's observed state; never treats a disconnect as empty configuration.</summary>
    public void ApplySessionState()
    {
        DisconnectedText = _session.State switch
        {
            ProviderConnectionState.Disconnected => "The tray panel lost the HF Drive provider. Reconnect to see live status.",
            ProviderConnectionState.Connecting => "Connecting to the HF Drive provider…",
            ProviderConnectionState.Failed => _session.LastError ?? "The HF Drive provider connection failed.",
            ProviderConnectionState.Ready => _session.StatusText,
            _ => _session.StatusText,
        };

        if (_session.State != ProviderConnectionState.Ready)
        {
            if (_session.State == ProviderConnectionState.Connecting && !_status.HasStatus)
            {
                PanelState = TrayPanelState.Loading;
            }
            else
            {
                PanelState = TrayPanelState.Disconnected;
            }
        }
        else if (!_status.HasStatus || _statusGeneration != _session.Generation)
        {
            PanelState = TrayPanelState.Loading;
        }
        else
        {
            PanelState = Connections.Count == 0 ? TrayPanelState.NeedsSetup : TrayPanelState.Ready;
        }

        if (_session.LastError is { } error)
        {
            WarningText = error;
        }

        OnPropertyChanged(nameof(HasListActivityFeature));
        // A disconnect/failed session invalidates readiness immediately instead
        // of leaving a stale success on screen.
        UpdateAllSynced();
    }

    private TrayStatusApplyResult ApplyStatus(long generation, StatusChangedEvent status, bool freshCollection, long walkTicket = 0)
    {
        if (generation != _session.Generation) return new TrayStatusApplyResult(TrayStatusApplyOutcome.Rejected, false);
        bool generationChanged = _statusGeneration != generation;
        Guid? previousSelectedId = SelectedConnection?.Status.ConnectionId;
        ConnectionStatus? previousSelectedStatus = previousSelectedId is { } previousId
            && _status.Records.TryGetValue(previousId, out ConnectionStatus? previous)
                ? previous
                : null;
        if (generationChanged)
        {
            _statusGeneration = generation;
            _status.Reset();
            _evidence.SessionChanged();
            _selectedConnectionId = null;
        }
        // A result older than the newest applied sequence — or an already
        // applied revision — is superseded and dead on arrival: it may not
        // replace the fresher records or the rows built from them, and a
        // duplicate may never rebuild the surface (that reloads the selector's
        // paged activity/history with no new observation behind it). Only a
        // fresh full collection may same-sequence restore the evidence; see
        // TrayStatusLedger.ApplyObserved.
        TrayStatusApplyResult applied = _status.ApplyObserved(status, _evidence, freshCollection, walkTicket);
        if (applied.Outcome != TrayStatusApplyOutcome.Applied)
        {
            UpdateAllSynced();
            return applied;
        }

        // Rows follow connection ids and reconcile in place: a changed record
        // updates its row, the collection is never cleared, so the selected
        // item and the paged lists behind it survive every status revision.
        TrayConnectionRows.Reconcile(
            Connections,
            _status.Records.Values.OrderBy(c => c.RootPath, StringComparer.OrdinalIgnoreCase).ToList());

        // Keep the selection reference stable across status events so a routine
        // status delta never restarts the per-connection loads.
        Guid? selectedId = SelectedConnection?.Status.ConnectionId;
        TrayConnectionRow? desired = selectedId is { } id
            ? Connections.FirstOrDefault(r => r.Status.ConnectionId == id) ?? Connections.FirstOrDefault()
            : Connections.FirstOrDefault();
        if (!ReferenceEquals(SelectedConnection, desired))
            SelectedConnection = desired;
        else
        {
            // The retained row keeps its instance across statuses and
            // reconnects: the cached selection id stays synchronized with it,
            // or a later removal compares null against null and skips the
            // retirement of the previous selection's work.
            _selectedConnectionId = SelectedConnection?.Status.ConnectionId;
            OnPropertyChanged(nameof(HasConnectionSelector));
            OnPropertyChanged(nameof(HasConnectionControls));
            if (generationChanged)
            {
                // A provider reconnect keeps the same selected connection, but
                // every loaded page belongs to the old session generation:
                // reset and reload once per generation, deferred while hidden.
                TriggerSelectionReload();
            }
        }

        UpdateAvatar(status.Account);
        UpdateAllSynced();
        UpdatePauseResume();
        ApplySessionState();
        RebuildIssues();

        // Rows/summary/issues still update above. Only an activity-relevant
        // revision prompts the same bounded poll as the timer; routine status
        // deltas and connection-row rebuilds never restart paged history.
        if (!generationChanged
            && previousSelectedStatus is not null
            && SelectedConnection is { } selected
            && previousSelectedId == selected.Status.ConnectionId
            && HasActivityRevisionChanged(previousSelectedStatus, selected.Status)
            && IsPanelVisible)
        {
            _ = PollCoreAsync(_visible.Token, timerTick: false);
        }
        return applied;
    }

    private static bool HasActivityRevisionChanged(ConnectionStatus previous, ConnectionStatus current) =>
        previous.Mode != current.Mode
        || previous.Capability != current.Capability
        || previous.State != current.State
        || previous.Hydration != current.Hydration
        || previous.ObservedCommit != current.ObservedCommit
        || previous.PublishedCommit != current.PublishedCommit
        || previous.AppliedCommit != current.AppliedCommit
        || previous.ObservedGeneration != current.ObservedGeneration
        || previous.PendingFiles != current.PendingFiles
        || previous.DirtyFiles != current.DirtyFiles
        || previous.ConflictFiles != current.ConflictFiles
        || previous.PendingUploadBytes != current.PendingUploadBytes
        || !Equals(previous.LastError, current.LastError);

    /// <summary>
    /// Publishes the current account's validated avatar URI. A missing/invalid
    /// URI is published as null (the panel falls back to CatchingHuggy). An
    /// account change clears the previous URI first, so the previous user's
    /// picture is never shown for a new account.
    /// </summary>
    private void UpdateAvatar(AccountStatus account)
    {
        string? accountKey = account.Profile?.AccountKey;
        if (!string.Equals(accountKey, _avatarAccountKey, StringComparison.Ordinal))
        {
            _avatarAccountKey = accountKey;
            AvatarUri = null;
            OnPropertyChanged(nameof(AvatarAutomationName));
        }
        if (account.State != AuthenticationState.SignedIn)
        {
            if (AvatarUri is not null) AvatarUri = null;
            return;
        }

        // Defensive validation at the display boundary: the provider already
        // rejects anything that is not an HTTPS huggingface.co (subdomain) URL
        // without embedded credentials. Never build a request from anything
        // else; the image loader performs an anonymous GET only.
        Uri? next = null;
        if (Uri.TryCreate(account.Profile?.AvatarUrl, UriKind.Absolute, out Uri? candidate)
            && candidate.Scheme == Uri.UriSchemeHttps
            && string.IsNullOrEmpty(candidate.UserInfo)
            && (candidate.Host.Equals("huggingface.co", StringComparison.OrdinalIgnoreCase)
                || candidate.Host.EndsWith(".huggingface.co", StringComparison.OrdinalIgnoreCase)))
        {
            next = candidate;
        }
        if (AvatarUri != next) AvatarUri = next;
    }

    // ── Data loading (bounded, cancellable, stale-guarded) ───────────────

    private void CancelLoad()
    {
        // A superseding load only cancels: the running load owns disposal of
        // its scope, so its continuations can never observe a disposed source.
        _loadScope?.Cancel();
        _loadScope = null;
    }

    /// <summary>(Connection, session generation) the displayed activity rows were loaded for.</summary>
    private (Guid ConnectionId, long Generation)? _activityOwner;

    /// <summary>Increments whenever the user's selection changes: work issued
    /// for an older selection never reloads over the newer one.</summary>
    private long _selectionRevision;

    /// <summary>Reloads activity, issues and history for the current selection.
    /// The result is the per-list outcome: a recorded failure or a skipped
    /// occupied slot is not "refreshed", and a disconnected or selection-less
    /// session requests nothing.</summary>
    private Task<TrayReloadOutcome> ReloadSelectionAsync(CancellationToken cancellationToken)
    {
        (Guid ConnectionId, long Generation)? owner = SelectedConnection is { } ownerRow
            ? (ownerRow.Status.ConnectionId, _session.Generation)
            : ((Guid ConnectionId, long Generation)?)null;
        bool ownerChanged = _activityOwner != owner;
        // A reload deliberately supersedes anything deferred while hidden: it
        // refetches the head, so the old request's cursor no longer applies.
        _pending.Supersede();
        _historySeen.Clear();
        _historyCursor = null;
        _historyLoaded = false;
        HistoryItems.Clear();
        _conflicts.Reset();
        _conflictRecords.Clear();
        // A reload retires the old tail's in-flight responses synchronously:
        // they may not clear errors, set the loading flags or take over the
        // cursors and paging state the fresh load owns.
        if (SelectedConnection is { } reloaded)
        {
            _requestErrors.Invalidate(reloaded.Status.ConnectionId, TrayRequestKind.History);
            _requestErrors.Invalidate(reloaded.Status.ConnectionId, TrayRequestKind.Conflicts);
        }
        _activity.Reset();
        HasMoreActivity = false;
        HasMoreHistory = false;
        HasMoreIssues = false;
        _activityAcceptedFor = null;
        if (ownerChanged)
        {
            // The displayed rows and issues belong to another connection or
            // session generation: old filenames — and stale Resolve
            // navigation — must never survive a missing or failing
            // list_activity in the new session, so both are cleared and the
            // issues rebuilt synchronously, before any await.
            _activityOwner = owner;
            ActivityItems.Clear();
            RebuildIssues();
        }
        if (_session.State != ProviderConnectionState.Ready || SelectedConnection is null)
        {
            // The outgoing load is cancelled on every selection change before
            // the replacement is decided: with no replacement, the removed
            // drive's activity/conflicts/history RPCs must not keep the load
            // scope — and the display lane behind it — alive until they
            // settle.
            CancelLoad();
            ActivityItems.Clear();
            HistoryItems.Clear();
            RebuildIssues();
            return Task.FromResult(TrayReloadOutcome.Nothing);
        }
        return LoadSelectionAsync(cancellationToken);
    }

    private async Task<TrayReloadOutcome> LoadSelectionAsync(CancellationToken cancellationToken)
    {
        if (SelectedConnection is not { } row || _session.State != ProviderConnectionState.Ready)
            return TrayReloadOutcome.Nothing;
        Guid connectionId = row.Status.ConnectionId;
        long generation = _session.Generation;
        CancelLoad();
        var scope = new TrayLoadScope(_lifetime.Token, cancellationToken);
        _loadScope = scope;
        object operation = new();
        try
        {
            // The token is captured before the first await and every later
            // check observes it; between pages a cancellation or a session
            // change stops the load instead of issuing another request. Every
            // list reports its own outcome: a recorded failure or a skipped
            // occupied slot is never counted as refreshed.
            TrayListOutcome activity = await LoadActivityPageAsync(connectionId, generation, cursor: null, replace: true,
                TrayActivityRequest.Reload, scope.Token, scope.SelectionToken, operation).ConfigureAwait(true);
            if (scope.IsCancelled || IsStale(generation, connectionId))
                return TrayReloadOutcome.Of(activity, TrayListOutcome.Cancelled, TrayListOutcome.Cancelled);
            TrayListOutcome conflicts = await LoadConflictsPageAsync(connectionId, generation, cursor: null, scope.Token).ConfigureAwait(true);
            if (scope.IsCancelled || IsStale(generation, connectionId))
                return TrayReloadOutcome.Of(activity, conflicts, TrayListOutcome.Cancelled);
            TrayListOutcome history = _historyLoaded
                ? TrayListOutcome.Accepted
                : await LoadHistoryPageAsync(connectionId, generation, cursor: null, scope.Token).ConfigureAwait(true);
            // An activity refill deferred while hidden may have been replayed
            // while this reload aggregated — a reopen started it during the
            // conflicts and history loads. The retained result is consumed
            // here, rechecking for a newer same-operation attempt after each
            // awaited one: the reload counts what actually landed, never the
            // first attempt's cancellation while its replacement succeeds.
            Task<TrayListOutcome>? consumed = null;
            while (_pending.JoinReplay(operation, connectionId, generation, cursor: null) is { } replay
                && !ReferenceEquals(replay, consumed))
            {
                consumed = replay;
                activity = await replay;
                if (activity == TrayListOutcome.Accepted) break;
            }
            if (consumed is not null) _pending.RetireOutcome(operation);
            return TrayReloadOutcome.Of(activity, conflicts, history);
        }
        catch (OperationCanceledException) when (scope.IsCancelled)
        {
            return TrayReloadOutcome.Of(TrayListOutcome.Cancelled, TrayListOutcome.Cancelled, TrayListOutcome.Cancelled);
        }
        finally
        {
            if (ReferenceEquals(_loadScope, scope)) _loadScope = null;
            scope.Dispose();
        }
    }

    private bool IsStale(long generation, Guid connectionId) =>
        generation != _session.Generation
        || SelectedConnection?.Status.ConnectionId != connectionId
        || _disposed;

    private async Task<TrayListOutcome> LoadActivityPageAsync(Guid connectionId, long generation, string? cursor, bool replace, TrayActivityRequest request, CancellationToken cancellationToken, CancellationToken issuingToken = default, object? operation = null, long attempt = 0)
    {
        // Every request run is identified by its dispatch attempt; a direct
        // click or poll allocates its id when the request starts, so its retry
        // joins only replacements dispatched after it began — never a retained
        // replay from an earlier request that merely matches operation and
        // cursor (an old failed replay would otherwise be served as this
        // click's outcome and no owed replacement would be sent).
        if (attempt == 0) attempt = _pending.NextDispatchAttempt();
        // One attempt's own dispatch state: the refill its own release starts
        // is handed back here so its retry joins that exact task instead of
        // racing it with a second admission.
        var dispatch = new ActivityDispatch();
        TrayListOutcome outcome = await RunActivityRequestAsync(connectionId, generation, cursor, replace, request, cancellationToken, dispatch);
        if (outcome == TrayListOutcome.Deferred)
        {
            // A stale-rejected response owes a replacement refill: it runs now
            // that the request slot is released and its outcome is this list's
            // outcome — the reload counts the replacement, not a rejection.
            // Hidden, the refill is deferred to the reopen, reported as
            // deferred and never counted as accepted.
            outcome = await RetryActivityRequestAsync(connectionId, generation, cursor, issuingToken, operation, dispatch.ReleasedReplay, attempt);
        }
        return outcome;
    }

    /// <summary>One attempt's dispatch state: the replacement its own release
    /// dispatched, with its request identity.</summary>
    private sealed class ActivityDispatch
    {
        public TrayDispatchedReplay? ReleasedReplay;
    }

    private async Task<TrayListOutcome> RunActivityRequestAsync(Guid connectionId, long generation, string? cursor, bool replace, TrayActivityRequest request, CancellationToken cancellationToken, ActivityDispatch dispatch)
    {
        if (!HasListActivityFeature)
        {
            IsFeatureUnavailable = true;
            FeatureUnavailableText =
                "This provider does not report live sync activity. Restart HF Drive (or update it) to see the files and folders that are currently syncing.";
            RebuildIssues();
            return TrayListOutcome.Skipped;
        }

        // Requests are scoped to the selected feed: a polling refresh defers
        // instead of superseding the user's in-flight Show-more continuation,
        // whose response the shared request stamp would otherwise drop as
        // stale, while another drive's request never blocks this feed.
        long? requestTicket = _activity.TryBegin(request, connectionId, generation);
        if (requestTicket is null) return TrayListOutcome.Skipped;
        // A direct admission serves whatever refill was waiting on this slot
        // and consumes its marker: a failing request may never re-send a
        // hand-off a later open already served.
        _pending.TakeHandoff(TrayRequestKind.Activity, connectionId, generation);
        IsFeatureUnavailable = false;
        FeatureUnavailableText = string.Empty;
        TrayRequestStamp stamp = _requestErrors.BeginRequest(connectionId, TrayRequestKind.Activity, generation);
        // The recovery epoch and the shared per-drive probe ticket, captured
        // at issuance: a result coming back across a status recovery — or
        // superseded by a newer probe — must never be recorded as current
        // evidence (see TraySyncEvidenceBook).
        long probeEpoch = _evidence.Epoch;
        long probeTicket = _evidence.IssueProbeTicket(connectionId);
        IsActivityLoading = true;
        UpdateActivityStateText();
        try
        {
            ListActivityResult page = await _session.SendAsync(Commands.ListActivity, new ListActivityRequest
            {
                ConnectionId = connectionId,
                Cursor = cursor,
                Limit = PageSize,
                // The live send estimate is opt-in and only for a provider that
                // advertised it; the member is omitted entirely otherwise.
                IncludeSendProgress = HasSendProgressFeature ? true : null,
            }, cancellationToken).ConfigureAwait(true);
            // A superseded request (an older page from before a newer request
            // of this kind) is dead: it may not clear the slot's error or apply
            // page data. The current request's fresh success clears only its
            // own recorded failure and stamps the accepted page for its exact
            // connection/generation even if the selection has since moved on.
            // The shared acceptance rule: the stamp, session and evidence
            // checks decide whether the response is valid evidence for its
            // drive at all (see TrayResponsePolicy).
            TrayResponseDisposition disposition = TrayResponsePolicy.Decide(
                stampCurrent: _requestErrors.IsCurrent(stamp),
                sessionCurrent: generation == _session.Generation && !_disposed,
                evidenceFresh: probeEpoch == _evidence.Epoch
                    && !_evidence.IsSupersededEvidence(connectionId, probeTicket),
                selectionMatches: SelectedConnection?.Status.ConnectionId == connectionId);
            if (disposition == TrayResponseDisposition.Dead) return TrayListOutcome.Cancelled;
            if (disposition == TrayResponseDisposition.StaleEvidence)
            {
                // Stale evidence — issued before a status recovery or
                // superseded by a newer probe result — must not apply at all
                // (no rows, no cursor, no evidence), and the displayed head is
                // refilled from a page that postdates the accepted evidence.
                // The refill is owed: the head always, and the user's
                // continuation too while its cursor is still current — a
                // confirming status must not void the click.
                return cursor is null || _activity.Cursor == cursor
                    ? TrayListOutcome.Deferred
                    : TrayListOutcome.Cancelled;
            }

            // Every rejection check has passed: the response is valid
            // per-drive evidence and dismisses that drive's old error even
            // when another connection is now selected. Only the displayed
            // rows and cursors below gate on the selection.
            _requestErrors.ClearFreshSuccess(stamp);
            // This response is the deferred request's own acceptance: only now
            // does the click stop replaying on the next reopen. A different
            // request being accepted leaves the deferred one owed.
            _pending.Accept(connectionId, generation, cursor);
            if (cursor is null)
                _evidence.RecordProbe(new TrayActivityProbe(
                    connectionId,
                    generation,
                    hasItems: page.Items.Count > 0,
                    hasMore: page.NextCursor is not null), probeEpoch, probeTicket);
            else
                // A nonempty continuation is positive work evidence recorded
                // against the shared probe ticket; an empty continuation never
                // proves idle (it may sit behind earlier pages).
                _evidence.RecordContinuationEvidence(connectionId, generation, probeEpoch, probeTicket,
                    page.Items.Count, page.NextCursor is not null);
            if (disposition == TrayResponseDisposition.DriveOnly) return TrayListOutcome.Accepted;

            // The displayed-feed marker belongs below the selection gate: a
            // reply for another connection must never make the current
            // selection claim Loading above its already loaded rows.
            _activityAcceptedFor = (connectionId, generation);

            if (cursor is null)
            {
                // The feed reconciles the refreshed head against the loaded
                // tail (byte progress advances, deeper rows survive) and
                // replaces everything when the observed page is the complete
                // terminal listing, resetting the cursor and paging flag.
                _activity.ApplyFirstPage(ActivityItems, row => row.Record, record => new TrayActivityRow(record),
                    page.Items, page.NextCursor, replace);
            }
            else
            {
                _activity.ApplyContinuationPage(ActivityItems, row => row.Record, record => new TrayActivityRow(record),
                    page.Items, page.NextCursor);
            }
            // The feed cursor may have moved on: a deferred continuation that
            // no longer addresses it retires instead of paging from an
            // obsolete position.
            _pending.ReconcileFeed(_activity.Cursor);
            HasMoreActivity = _activity.HasMore;
            return TrayListOutcome.Accepted;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Cancellation means the activity state is unknown again: never
            // reuse the previous success as current evidence. A superseded
            // request may not erase the newer request's recorded evidence.
            if (_requestErrors.IsCurrent(stamp) && generation == _session.Generation)
                _evidence.RemoveProbe(connectionId, probeEpoch, probeTicket);
            return TrayListOutcome.Cancelled;
        }
        catch (Exception ex)
        {
            if (generation != _session.Generation || _disposed) return TrayListOutcome.Cancelled;
            // A superseded request's late failure is dead on arrival: the
            // newer request's outcome stands.
            if (!_requestErrors.IsCurrent(stamp)) return TrayListOutcome.Cancelled;
            // A failed activity query is not evidence of idle: record the
            // failure so readiness can never celebrate on stale success, even
            // if the selection has since moved to another connection.
            _evidence.RecordProbe(TrayActivityProbe.FailedProbe(connectionId, generation), probeEpoch, probeTicket);
            _requestErrors.RecordFailure(stamp, TrayObservedError.FromException(ex));
            return TrayListOutcome.Failed;
        }
        finally
        {
            // The ticket ends first: the CanExecute notify for Show more must
            // observe the feed as free, or the visible button stays disabled.
            bool released = _activity.End(connectionId, generation, requestTicket.Value);
            _requestErrors.EndRequest(stamp);
            if (_requestErrors.IsCurrent(stamp)) IsActivityLoading = false;
            RebuildIssues();
            UpdateAllSynced();
            LoadMoreActivityCommand.NotifyCanExecuteChanged();
            // Only the release of the feed's current ticket dispatches the
            // waiting refill: a superseded request's late end may never
            // consume the newer owner's hand-off. The dispatched refill comes
            // back with its request identity — its retry settles only its own
            // request, never another request's replay.
            if (released) dispatch.ReleasedReplay = HandOffBlockedRefill(TrayRequestKind.Activity, connectionId, generation);
        }
    }

    /// <summary>
    /// The replacement refill for a stale-rejected response. It runs only for
    /// a still-current request shape and returns the replacement's outcome;
    /// hidden, the exact request is retained for the reopen and the refill is
    /// reported as deferred — never counted as accepted. The decision sequence
    /// is <see cref="TrayRetryFlow.RetryAsync"/> under this run's dispatch
    /// attempt, so the retry never joins its own tracked replay.
    /// </summary>
    private Task<TrayListOutcome> RetryActivityRequestAsync(Guid connectionId, long generation, string? cursor, CancellationToken issuingToken, object? operation, TrayDispatchedReplay? releasedReplay, long attempt) =>
        TrayRetryFlow.RetryAsync(_pending, _selectionWork,
            new TrayDeferredActivityRequest(connectionId, generation, cursor, operation),
            issuingToken, attempt, releasedReplay,
            new TrayRetryView(
                () => IsStale(generation, connectionId),
                () => _activity.Cursor,
                () => IsPanelVisible,
                () => _selectionRevision,
                () => _visible.Token),
            SendActivityReplacement);

    /// <summary>
    /// Sends one replacement activity request for the retry flow. The attempt
    /// runs under the operation-owned cancellation — the source the slot owns
    /// and only a supersession or retirement cancels — linked with this
    /// attempt's visibility and the issuing selection's own cancellation,
    /// exactly like a reopened replay: switching the selection cancels this
    /// drive's attempt even without hiding. The raw issuing token is never
    /// linked here: for a poll it is the tray lifetime, which a selection
    /// switch does not cancel, so A's replacement request would keep owning
    /// the display lane after the switch to B. The loader receives the same
    /// owned token, so its own re-store reuses the owner instead of cancelling
    /// the source behind the token it links to.
    /// </summary>
    private Task<TrayListOutcome> SendActivityReplacement(TrayDeferredActivityRequest request, long attempt, CancellationToken attemptToken) =>
        LoadActivityPageAsync(request.ConnectionId, request.Generation, request.Cursor,
            replace: request.Cursor is null && !_activity.PagedBeyondFirst,
            request.Cursor is null ? TrayActivityRequest.PollRefresh : TrayActivityRequest.Continuation,
            attemptToken, _pending.IssuingToken, request.Operation, attempt);

    /// <summary>
    /// Runs the reopen refill that this exact request slot had blocked (see
    /// <see cref="TrayDeferredActivitySlot"/>). Each release services only its
    /// own waiting operation — a failed activity replay may never be restarted
    /// by the history slot's release, and the history refill may never be
    /// skipped behind an activity one — and the hand-off is consumed only
    /// while the panel is visible: a release while hidden leaves it to the
    /// reopen that replans anyway. The dispatched refill is returned with its
    /// request identity and operation, so the releasing attempt credits only
    /// its own request's replay.
    /// </summary>
    private TrayDispatchedReplay? HandOffBlockedRefill(TrayRequestKind kind, Guid connectionId, long generation)
    {
        if (!IsPanelVisible || _disposed || !_pending.TakeHandoff(kind, connectionId, generation)) return null;
        CancellationToken token = _visible.Token;
        if (kind == TrayRequestKind.Activity)
        {
            if (_pending.Current is { } request && !request.IsStaleFor(connectionId, generation))
                return TrayRetryFlow.DispatchReplay(_pending, _selectionWork, request, _visible.Token, SendActivityReplacement);
            return null;
        }
        if (kind == TrayRequestKind.History)
        {
            if (_historyLoaded || SelectedConnection is null) return null;
            if (_requestErrors.IsInFlight(connectionId, TrayRequestKind.History, generation))
            {
                _pending.Blocked(kind, connectionId, generation);
                return null;
            }
            _ = LoadHistoryPageAsync(connectionId, generation, cursor: null, token);
        }
        return null;
    }

    private async Task<TrayListOutcome> LoadConflictsPageAsync(Guid connectionId, long generation, string? cursor, CancellationToken cancellationToken)
    {
        // A head joins the slot's in-flight request instead of superseding a
        // newer click with a second head over it.
        if (cursor is null && _requestErrors.IsInFlight(connectionId, TrayRequestKind.Conflicts, generation))
            return TrayListOutcome.Skipped;
        TrayRequestStamp stamp = _requestErrors.BeginRequest(connectionId, TrayRequestKind.Conflicts, generation);
        _pending.TakeHandoff(TrayRequestKind.Conflicts, connectionId, generation);
        IsIssuesLoading = true;
        try
        {
            ListConflictsResult page = await _session.SendAsync(Commands.ListConflicts, new ListConflictsRequest
            {
                ConnectionId = connectionId,
                Cursor = cursor,
                Limit = PageSize,
            }, cancellationToken).ConfigureAwait(true);
            // A superseded request is dead: it may not clear the slot's error
            // or apply page data. The current request's fresh accepted page
            // (even an empty one) clears only this request's recorded failure;
            // connection and other request errors are untouched and stay
            // visible until their own data recovers.
            // The shared acceptance rule (see TrayResponsePolicy): a valid
            // response clears its drive's recorded error even when another
            // connection is now selected; only the displayed rows and cursors
            // below gate on the selection.
            TrayResponseDisposition disposition = TrayResponsePolicy.Decide(
                stampCurrent: _requestErrors.IsCurrent(stamp),
                sessionCurrent: generation == _session.Generation && !_disposed,
                evidenceFresh: true,
                selectionMatches: SelectedConnection?.Status.ConnectionId == connectionId);
            if (disposition is TrayResponseDisposition.Dead or TrayResponseDisposition.StaleEvidence) return TrayListOutcome.Cancelled;
            _requestErrors.ClearFreshSuccess(stamp);
            if (disposition == TrayResponseDisposition.DriveOnly) return TrayListOutcome.Accepted;

            // A refreshed head reconciles by id — a resolution change updates
            // its entry — and a terminal head is the complete listing, so
            // records it did not carry are gone and no stale Resolve row
            // survives. Continuations accumulate the pages the user asked for.
            if (cursor is null)
            {
                TrayConflictRecords.ApplyHead(_conflictRecords, page.Items, page.NextCursor is null);
                _conflicts.ApplyHead(page.Items.Select(c => c.ConflictId).ToList(), page.NextCursor);
            }
            else
            {
                TrayConflictRecords.ApplyContinuation(_conflictRecords, page.Items);
                // A rebased traversal that just reached its end is the
                // complete listing below the head: records it never
                // reobserved are gone, and their Resolve rows with them.
                if (_conflicts.ApplyContinuation(page.Items.Select(c => c.ConflictId).ToList(), page.NextCursor) is { } traversal)
                    TrayConflictRecords.PruneTo(_conflictRecords, traversal);
            }
            HasMoreIssues = _conflicts.HasMore;
            return TrayListOutcome.Accepted;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return TrayListOutcome.Cancelled;
        }
        catch (Exception ex)
        {
            if (generation != _session.Generation || _disposed) return TrayListOutcome.Cancelled;
            // A superseded request's late failure is dead on arrival.
            if (!_requestErrors.IsCurrent(stamp)) return TrayListOutcome.Cancelled;
            _requestErrors.RecordFailure(stamp, TrayObservedError.FromException(ex));
            return TrayListOutcome.Failed;
        }
        finally
        {
            bool released = _requestErrors.EndRequest(stamp);
            if (_requestErrors.IsCurrent(stamp)) IsIssuesLoading = false;
            RebuildIssues();
            LoadMoreIssuesCommand.NotifyCanExecuteChanged();
            if (released) HandOffBlockedRefill(TrayRequestKind.Conflicts, connectionId, generation);
        }
    }

    private async Task<TrayListOutcome> LoadHistoryPageAsync(Guid connectionId, long generation, string? cursor, CancellationToken cancellationToken)
    {
        // A head joins the slot's in-flight request instead of superseding a
        // newer click with a second head over it.
        if (cursor is null && _requestErrors.IsInFlight(connectionId, TrayRequestKind.History, generation))
            return TrayListOutcome.Skipped;
        TrayRequestStamp stamp = _requestErrors.BeginRequest(connectionId, TrayRequestKind.History, generation);
        _pending.TakeHandoff(TrayRequestKind.History, connectionId, generation);
        IsHistoryLoading = true;
        UpdateHistoryStateText();
        try
        {
            ListHistoryResult page = await _session.SendAsync(Commands.ListHistory, new ListHistoryRequest
            {
                ConnectionId = connectionId,
                Cursor = cursor,
                Limit = PageSize,
            }, cancellationToken).ConfigureAwait(true);
            // A superseded request is dead: it may not clear the slot's error
            // or apply page data. The current request's fresh accepted page
            // clears only this request's recorded failure.
            // The shared acceptance rule (see TrayResponsePolicy): a valid
            // response clears its drive's recorded error even when another
            // connection is now selected; only the displayed rows below gate
            // on the selection.
            TrayResponseDisposition disposition = TrayResponsePolicy.Decide(
                stampCurrent: _requestErrors.IsCurrent(stamp),
                sessionCurrent: generation == _session.Generation && !_disposed,
                evidenceFresh: true,
                selectionMatches: SelectedConnection?.Status.ConnectionId == connectionId);
            if (disposition is TrayResponseDisposition.Dead or TrayResponseDisposition.StaleEvidence) return TrayListOutcome.Cancelled;
            _requestErrors.ClearFreshSuccess(stamp);
            if (disposition == TrayResponseDisposition.DriveOnly) return TrayListOutcome.Accepted;

            foreach (HistoryRecord record in page.Items)
            {
                if (_historySeen.Add(record.CommitId))
                    HistoryItems.Add(new TrayHistoryRow(record));
            }
            _historyCursor = page.NextCursor;
            HasMoreHistory = page.NextCursor is not null;
            _historyLoaded = true;
            return TrayListOutcome.Accepted;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return TrayListOutcome.Cancelled;
        }
        catch (Exception ex)
        {
            if (generation != _session.Generation || _disposed) return TrayListOutcome.Cancelled;
            // A superseded request's late failure is dead on arrival.
            if (!_requestErrors.IsCurrent(stamp)) return TrayListOutcome.Cancelled;
            _requestErrors.RecordFailure(stamp, TrayObservedError.FromException(ex));
            return TrayListOutcome.Failed;
        }
        finally
        {
            bool released = _requestErrors.EndRequest(stamp);
            if (_requestErrors.IsCurrent(stamp)) IsHistoryLoading = false;
            RebuildIssues();
            LoadMoreHistoryCommand.NotifyCanExecuteChanged();
            if (released) HandOffBlockedRefill(TrayRequestKind.History, connectionId, generation);
        }
    }

    private bool CanLoadMoreActivity() =>
        HasMoreActivity
        && SelectedConnection is { } row
        && !_activity.IsInFlight(row.Status.ConnectionId, _session.Generation);

    [RelayCommand(CanExecute = nameof(CanLoadMoreActivity), AllowConcurrentExecutions = true)]
    private async Task LoadMoreActivityAsync()
    {
        // Parameterless entry with the independently owned lifetime token:
        // the generated command must never auto-cancel the previous click —
        // the feed gate and the request stamps sequence them instead.
        if (SelectedConnection is not { } row || _activity.Cursor is not { } cursor) return;
        await LoadActivityPageAsync(row.Status.ConnectionId, _session.Generation, cursor,
            replace: false, TrayActivityRequest.Continuation, _lifetime.Token,
            issuingToken: _lifetime.Token).ConfigureAwait(true);
    }

    private bool CanLoadMoreHistory() =>
        HasMoreHistory
        && _historyCursor is not null
        && SelectedConnection is { } row
        && !_requestErrors.IsInFlight(row.Status.ConnectionId, TrayRequestKind.History, _session.Generation);

    [RelayCommand(CanExecute = nameof(CanLoadMoreHistory), AllowConcurrentExecutions = true)]
    private async Task LoadMoreHistoryAsync()
    {
        if (SelectedConnection is not { } row || _historyCursor is not { } cursor) return;
        await LoadHistoryPageAsync(row.Status.ConnectionId, _session.Generation, cursor, _lifetime.Token).ConfigureAwait(true);
    }

    private bool CanLoadMoreIssues() =>
        HasMoreIssues
        && _conflicts.HasMore
        && SelectedConnection is { } row
        && !_requestErrors.IsInFlight(row.Status.ConnectionId, TrayRequestKind.Conflicts, _session.Generation);

    [RelayCommand(CanExecute = nameof(CanLoadMoreIssues), AllowConcurrentExecutions = true)]
    private async Task LoadMoreIssuesAsync()
    {
        if (SelectedConnection is not { } row || _conflicts.Cursor is not { } cursor) return;
        await LoadConflictsPageAsync(row.Status.ConnectionId, _session.Generation, cursor, _lifetime.Token).ConfigureAwait(true);
    }

    /// <summary>
    /// Explicit refresh of everything shown in the panel. It is never dropped:
    /// the runner joins the pass already running and then performs the
    /// requested reload (fresh status first, then the selection's pages and the
    /// readiness probes), gating every continuation on the lifetime and the
    /// session generation. A completion belonging to a retired session is
    /// ignored entirely; the report names only confirmed outcomes — never a
    /// reload that was skipped or that issued no request at all.
    /// </summary>
    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task RefreshAsync()
    {
        long generation = _session.Generation;
        TrayRefreshOutcome outcome = await _passes
            .RefreshAsync(() => BuildPassSteps(visibleOnly: false), _lifetime.Token).ConfigureAwait(true);
        if (_disposed || generation != _session.Generation) return;
        // The report is the persistent record of a completed action: past
        // tense, so a later disconnect or failed status poll can never leave a
        // stale freshness claim on the panel.
        LastActionText = TrayRefreshReport.Text(outcome.StatusConfirmed, outcome.Lists);
    }

    /// <summary>
    /// One bounded poll pass for the current selection. The displayed activity
    /// bytes and the bounded readiness probes refresh without waiting for
    /// <c>get_status</c>; the expensive status walk runs on its own decoupled
    /// lane (see <see cref="TrayPassRunner"/>). Called only while the panel is
    /// visible; the caller's cancellation stops it.
    /// </summary>
    public Task PollAsync(CancellationToken cancellationToken) =>
        PollCoreAsync(cancellationToken, timerTick: true);

    /// <summary>
    /// A pass triggered by an activity-relevant status revision: refreshes the
    /// displayed rows and probes promptly but never schedules or advances the
    /// status-walk cadence — full walks belong to the visible timer alone and
    /// run under its visibility token.
    /// </summary>
    private Task PollCoreAsync(CancellationToken cancellationToken, bool timerTick)
    {
        if (_disposed || PanelState != TrayPanelState.Ready) return Task.CompletedTask;
        return _passes.PollAsync(() => BuildPassSteps(visibleOnly: true), cancellationToken, timerTick);
    }

    /// <summary>
    /// The pass's operations for one poll or refresh, captured under the
    /// current session generation. Each step records its own failures and never
    /// throws; the runner gates every continuation after an await on
    /// <see cref="TrayPassSteps.IsCancelled"/> so disposal, a reconnect or (for
    /// automatic passes) a hide during one step can never let the pass continue
    /// against stale state.
    /// </summary>
    private TrayPassSteps BuildPassSteps(bool visibleOnly)
    {
        long generation = _session.Generation;
        long selectionRevision = _selectionRevision;
        return new TrayPassSteps
        {
            IsCancelled = () => _disposed || generation != _session.Generation || (visibleOnly && !IsPanelVisible),
            SessionGeneration = generation,
            // The reload belongs to the selection the click saw, captured at
            // issuing: a selection the user changed while the status walk ran
            // reloads through its own trigger instead of this pass clearing
            // its loaded pages or continuations.
            SelectionCurrent = () => selectionRevision == _selectionRevision,
            RefreshActivity = async cancellationToken =>
            {
                if (SelectedConnection is not { } row) return;
                Guid connectionId = row.Status.ConnectionId;
                // Selection-specific display work dies with the selection: a
                // switch cancels this drive's polled head (and the conflicts
                // head below) instead of leaving them to hold the display
                // lane — and the refresh queued behind it — for a drive the
                // user already left. The status walk and readiness probes keep
                // their account-wide tokens.
                using var selectionWork = _selectionWork.Link(cancellationToken);
                // Without deeper pages the first page is the whole displayed
                // list and replaces it; once the user paged, the poll
                // refreshes the first-page rows and keeps the loaded tail.
                await LoadActivityPageAsync(connectionId, generation, cursor: null,
                    replace: !_activity.PagedBeyondFirst, TrayActivityRequest.PollRefresh, selectionWork.Token,
                    issuingToken: _lifetime.Token).ConfigureAwait(true);
                if (IsStale(generation, connectionId)) return;
                // The polling conflicts refresh defers while the user's
                // Show-more continuation owns the slot: it must not supersede
                // that request's stamp and silently drop its response.
                if (!_requestErrors.IsInFlight(connectionId, TrayRequestKind.Conflicts, generation))
                    await LoadConflictsPageAsync(connectionId, generation, cursor: null, selectionWork.Token).ConfigureAwait(true);
            },
            CollectStatus = cancellationToken => RefreshStatusAsync(generation, cancellationToken),
            ProbeReadiness = cancellationToken => RefreshSyncReadinessAsync(generation, cancellationToken),
            ReloadSelection = ReloadSelectionAsync,
        };
    }

    /// <summary>
    /// The shared fresh-status path behind the decoupled status walk and
    /// explicit refresh. The result is the explicit outcome the walk lane
    /// joins on: true only when a reply was observed and applied for this
    /// session — a collector observes cancellation to abort, while a reply
    /// that landed before a hide's cancel still counts as delivered.
    /// </summary>
    private async Task<bool> RefreshStatusAsync(long generation, CancellationToken cancellationToken)
    {
        if (_disposed || _session.State != ProviderConnectionState.Ready) return false;
        // One walk, one issuance ticket: the sequence checks govern the rows,
        // but only the newest walk to settle may change the freshness later
        // probes consult — an older walk's late reply can never undo a newer
        // walk's failure (and vice versa).
        long walk = _evidence.BeginStatusWalk();
        try
        {
            GetStatusResult status = await _session.SendAsync(
                Commands.GetStatus, new GetStatusRequest(), cancellationToken).ConfigureAwait(true);
            if (generation != _session.Generation || _disposed) return false;
            // The row result and the freshness settlement are separate facts:
            // rows can confirm while a replacement walk owns the freshness
            // (its collection failed first). Only a collection that certified
            // both reports the status as refreshed — otherwise the pass
            // runner follows the replacement walk in the lane or installs its
            // own collection, and the report says exactly what was confirmed.
            TrayStatusApplyResult applied = ApplyStatus(
                generation, TrayStatusLedger.FromGetStatus(status), freshCollection: true, walk);
            return applied.Outcome != TrayStatusApplyOutcome.Rejected && applied.FreshnessSettled;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception)
        {
            if (generation != _session.Generation || _disposed) return false;
            _evidence.RecordWalkFailed(walk);
            UpdateAllSynced();
            return false;
        }
    }

    /// <summary>
    /// Issues one bounded <c>list_activity</c> probe (<see cref="TraySyncReadiness.IdleProbeLimit"/>)
    /// per configured connection on every poll, so "no unfinished work" is
    /// current evidence for every drive independently of the displayed
    /// activity pagination. Probes are per connection and never touch the
    /// paged activity list.
    /// </summary>
    private async Task RefreshSyncReadinessAsync(long generation, CancellationToken cancellationToken)
    {
        // Probes are list_activity requests: without the feature there is
        // nothing to probe and readiness reports FeatureUnavailable anyway.
        if (!HasListActivityFeature) return;
        if (_session.State != ProviderConnectionState.Ready || !_status.HasStatus || _statusGeneration != generation) return;

        await TraySyncReadiness.ProbePassAsync(
            _status.Records.Keys.ToList(),
            id => _activity.IsInFlight(id, generation),
            _status.Records.ContainsKey,
            () => generation == _session.Generation && !_disposed,
            generation,
            _evidence,
            (id, request, token) => _session.SendAsync(Commands.ListActivity, request, token),
            cancellationToken,
            UpdateAllSynced).ConfigureAwait(true);
    }

    // ── Issues ──────────────────────────────────────────────────────────

    private void RebuildIssues()
    {
        IReadOnlyList<TrayIssueRow> rows = TrayIssueProjection.Build(
            _status.Records.Values.OrderBy(c => c.RootPath, StringComparer.OrdinalIgnoreCase).ToList(),
            _requestErrors,
            _session.Generation,
            _conflictRecords,
            ActivityItems.Select(row => row.Record).ToList(),
            SelectedConnection?.Status.ConnectionId);

        FileIssueItems.Clear();
        TrayIssueRow? connectionIssue = null;
        int connectionIssueCount = 0;
        foreach (TrayIssueRow row in rows)
        {
            if (row.Kind == TrayIssueKind.File)
            {
                FileIssueItems.Add(row);
                continue;
            }
            connectionIssue ??= row;
            connectionIssueCount++;
        }

        ConnectionIssue = connectionIssue;
        ConnectionIssueTitle = connectionIssueCount switch
        {
            0 => string.Empty,
            1 => connectionIssue!.Title,
            _ => $"{connectionIssue!.Title} (+{connectionIssueCount - 1} more)",
        };
        UpdateActivityStateText();
        UpdateHistoryStateText();
    }

    /// <summary>
    /// Recomputes the sync-activity section text from observed state only:
    /// real counts, a blocked-aware empty state and an explicit unavailable
    /// state — an empty queue while sync is blocked never looks healthy.
    /// </summary>
    private void UpdateActivityStateText()
    {
        Guid? selectedId = SelectedConnection?.Status.ConnectionId;
        bool requestFailed = !IsActivityLoading && selectedId is { } id
            && _requestErrors.FailuresFor(id, _session.Generation).Any(failure => failure.Kind == TrayRequestKind.Activity);
        bool accepted = selectedId is { } acceptedId && _activityAcceptedFor == (acceptedId, _session.Generation);
        ActivityStateText = TrayIssueProjection.ActivityStateText(
            featureAvailable: !IsFeatureUnavailable,
            responseAccepted: accepted,
            requestFailed: requestFailed,
            activityCount: ActivityItems.Count,
            activeCount: ActivityItems.Count(row => row.IsActive),
            syncBlocked: TrayIssueProjection.IsSyncBlocked(
                SelectedConnection?.Status, _requestErrors, _session.Generation,
                _conflictRecords, ActivityItems.Select(row => row.Record).ToList()),
            discoveryPending: TrayIssueProjection.IsPendingDiscoveryState(SelectedConnection?.Status));
        OnPropertyChanged(nameof(HasConnectionNote));
        OnPropertyChanged(nameof(HasConnectionControls));
    }

    /// <summary>
    /// Recomputes the committed-history section text from observed state only;
    /// a failed request stays visible until a fresh accepted page replaces it.
    /// </summary>
    private void UpdateHistoryStateText()
    {
        Guid? selectedId = SelectedConnection?.Status.ConnectionId;
        bool requestFailed = !IsHistoryLoading && selectedId is { } id
            && _requestErrors.FailuresFor(id, _session.Generation).Any(failure => failure.Kind == TrayRequestKind.History);
        HistoryStateText = TrayIssueProjection.HistoryStateText(HistoryItems.Count, _historyLoaded, requestFailed);
    }

    // ── All-synced evaluation ───────────────────────────────────────────

    private void UpdateAllSynced()
    {
        // Stale evidence never counts: a reconnect clears every probe, and
        // readiness also checks the probe's own session generation.
        if (_statusGeneration != _session.Generation || _session.State != ProviderConnectionState.Ready)
        {
            _evidence.ClearProbes();
        }

        // The book carries the freshness of the status evidence: after a
        // failed status collection the retained rows stay visible but are not
        // provably current, and readiness refuses to celebrate on them.
        TraySyncEvidence evidence = _evidence.Snapshot(
            hasAcceptedStatus: _status.HasStatus && _session.State == ProviderConnectionState.Ready,
            accountState: _status.Account?.State ?? AuthenticationState.SignedOut,
            sessionGeneration: _session.Generation,
            sessionMatches: _statusGeneration == _session.Generation && !_disposed,
            activityFeatureAvailable: HasListActivityFeature);

        IReadOnlyList<ConnectionStatus> statuses =
            _status.Records.Values.OrderBy(c => c.RootPath, StringComparer.OrdinalIgnoreCase).ToList();

        TrayReadinessResult result = TraySyncReadiness.Evaluate(statuses, evidence);
        IsAllSynced = result.Ready;
        ReadinessFailure = result.Ready ? null : result.Failure;
    }

    // ── Pause / resume and retry (real provider mutations) ──────────────

    private void UpdatePauseResume()
    {
        bool anyUnpaused = Connections.Any(c => c.Status.State != ConnectionState.WriteSyncPaused);
        PauseResumeText = anyUnpaused ? "Pause syncing" : "Resume syncing";
    }

    [RelayCommand]
    private async Task TogglePauseResumeAsync(CancellationToken cancellationToken)
    {
        if (_session.State != ProviderConnectionState.Ready || Connections.Count == 0 || IsCommandBusy) return;
        bool pause = Connections.Any(c => c.Status.State != ConnectionState.WriteSyncPaused);
        IsCommandBusy = true;
        try
        {
            if (pause)
            {
                PauseResult result = await _session.SendAsync(Commands.Pause, new PauseRequest
                {
                    OperationId = Guid.NewGuid(),
                    ConnectionId = null,
                }, cancellationToken).ConfigureAwait(true);
                LastActionText = $"Paused {result.PausedConnectionIds.Count} connection(s).";
            }
            else
            {
                ResumeResult result = await _session.SendAsync(Commands.Resume, new ResumeRequest
                {
                    OperationId = Guid.NewGuid(),
                    ConnectionId = null,
                }, cancellationToken).ConfigureAwait(true);
                LastActionText = $"Resumed {result.ResumedConnectionIds.Count} connection(s).";
            }
            await ReloadSelectionAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            LastActionText = $"Pause/resume failed: {ErrorMessage(ex)}";
        }
        finally
        {
            IsCommandBusy = false;
            UpdatePauseResume();
        }
    }

    /// <summary>Reconnects the shared session (used by the disconnected surface).</summary>
    [RelayCommand]
    private async Task ReconnectAsync(CancellationToken cancellationToken)
    {
        IsCommandBusy = true;
        try
        {
            await _session.ConnectAsync(cancellationToken).ConfigureAwait(true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception ex)
        {
            WarningText = $"Reconnect failed: {ErrorMessage(ex)}";
        }
        finally
        {
            IsCommandBusy = false;
            ApplySessionState();
        }
    }

    /// <summary>Selected connection changed: restart the per-connection loads.
    /// While the panel is hidden the load is deferred until it is shown again,
    /// so a hidden panel performs no background refresh.</summary>
    partial void OnSelectedConnectionChanged(TrayConnectionRow? value)
    {
        Guid? connectionId = value?.Status.ConnectionId;
        bool selectionChanged = _selectedConnectionId != connectionId;
        _selectedConnectionId = connectionId;
        if (selectionChanged) _selectionRevision++;
        OnPropertyChanged(nameof(HasConnectionSelector));
        OnPropertyChanged(nameof(HasConnectionControls));
        OnPropertyChanged(nameof(HasConnectionNote));
        if (!selectionChanged) return;
        // Every identity change retires the previous selection's display
        // work — including the removal of the last drive — so a delayed poll
        // or replay for a removed drive can never keep the display lane.
        // Only the replacement load needs a selection to load.
        TriggerSelectionReload();
    }

    /// <summary>Reloads the selection's pages now when visible; deferred while hidden.</summary>
    private void TriggerSelectionReload()
    {
        // The previous selection's display work (its polled head and refills)
        // is cancelled at the identity change itself — hidden or not — before
        // the replacement is decided: the removed drive's activity/conflicts/
        // history RPCs must not keep the load scope, and the display lane
        // behind it, alive until they settle. The account-wide status walk and
        // readiness probes run on their own lanes and keep going; only the
        // replacement load is deferred while hidden.
        _selectionWork.Switch();
        CancelLoad();
        if (IsPanelVisible) _ = ReloadSelectionAsync(_visible.Token);
        else _selectionDirty = true;
    }

    /// <summary>Called by the panel when it becomes visible: performs any load
    /// deferred while hidden.</summary>
    public void EnsureSelectionLoaded()
    {
        if (_disposed) return;
        if (SelectedConnection is null && !_selectionDirty) return;
        CancellationToken token = _visible.Token;
        Guid connectionId = SelectedConnection?.Status.ConnectionId ?? default;
        // The activity part of the reopen runs the shared production flow;
        // its plan also drives the missing history head below.
        TrayDispatchedReplay? activity = TrayRetryFlow.ReopenActivity(
            _pending, _selectionWork, _selectionDirty, connectionId, _session.Generation, _historyLoaded,
            (id, gen) => _activity.IsInFlight(id, gen),
            token, SendActivityReplacement, out TrayReopenPlan plan);
        _ = activity?.Replay;
        switch (plan.Action)
        {
            case TrayReopenAction.FullReload:
                _selectionDirty = false;
                _ = ReloadSelectionAsync(token);
                return;
            case TrayReopenAction.Nothing:
                return;
        }
        // Only the missing history head is requested for an unchanged
        // selection: the loaded activity and conflict pages are never reset
        // just because the panel hid. A dying request still holding the slot
        // hands off to its release instead of dropping this refill.
        if (plan.RequestHistory && SelectedConnection is not null)
        {
            if (_requestErrors.IsInFlight(connectionId, TrayRequestKind.History, _session.Generation))
            {
                _pending.Blocked(TrayRequestKind.History, connectionId, _session.Generation);
                return;
            }
            _ = LoadHistoryPageAsync(connectionId, _session.Generation, cursor: null, token);
        }
    }

    /// <summary>True while the tray panel is visible; hidden panels never poll
    /// or reload. Hiding cancels the automatic passes' visibility token.</summary>
    public bool IsPanelVisible
    {
        get => _isPanelVisible;
        set
        {
            if (_isPanelVisible == value) return;
            _isPanelVisible = value;
            if (!value)
            {
                // Cancel-only: in-flight automatic requests observe the token
                // safely, and the step checks stop what remains between
                // requests. Explicit refresh keeps the independent lifetime.
                _visible.Cancel();
                _visible = new CancellationTokenSource();
            }
        }
    }

    private bool _isPanelVisible;

    private static string ErrorMessage(Exception error) => error is ProtocolException protocol
        ? $"{protocol.Error.Code}: {protocol.Error.Message}"
        : error.Message;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _session.StateChanged -= OnSessionChanged;
        _session.StatusChanged -= OnStatusChanged;
        CancelLoad();
        // Cancel but never dispose the lifetime source: passes and loads that
        // are awaiting a response still observe its token after this point, and
        // a cancelled, undisposed source makes every such observation safe
        // instead of throwing out of a continuation mid-request.
        _lifetime.Cancel();
    }
}
