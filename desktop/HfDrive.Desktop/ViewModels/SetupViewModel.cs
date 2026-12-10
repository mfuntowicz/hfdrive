using System.Collections.ObjectModel;
using System.Collections.Specialized;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using HfDrive.Desktop.Interop;
using HfDrive.Desktop.Services;
using HfDrive.Protocol;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using XamlVisibility = Microsoft.UI.Xaml.Visibility;
using ProtocolVisibility = HfDrive.Protocol.Visibility;

namespace HfDrive.Desktop.ViewModels;

/// <summary>Combo-box entry for the connection access mode.</summary>
public sealed class ModeChoice
{
    public required ConnectionMode Mode { get; init; }
    public required string Display { get; init; }
    public required string Description { get; init; }
}

/// <summary>One probe check from the capability evidence attached to <c>connect</c>.</summary>
public sealed class ProbeCheckRow
{
    public ProbeCheckRow(ProbeCheck check) => Check = check;

    public ProbeCheck Check { get; }

    public string KindDisplay => Check.Kind switch
    {
        ProbeCheckKind.NativeUploadVisibleNatively => "Native upload visible natively",
        ProbeCheckKind.NativeUploadVisibleS3 => "Native upload visible through S3",
        ProbeCheckKind.GetBodyEtagCoherence => "GET body and ETag coherence",
        ProbeCheckKind.GuardedCreate => "Guarded initial create",
        ProbeCheckKind.ConcurrentSameEtag => "Concurrent writers with the same ETag",
        ProbeCheckKind.StaleOverwriteRejected => "Stale ETag overwrite rejected",
        ProbeCheckKind.AmbiguousCasRecovery => "Ambiguous CAS response recovered through ancestry",
        ProbeCheckKind.XetRangeReads => "Xet range reads equal the source slices",
        _ => Check.Kind.ToString(),
    };

    public string OutcomeDisplay => Check.Outcome switch
    {
        ProbeOutcome.Passed => "Passed",
        ProbeOutcome.Failed => "Failed",
        ProbeOutcome.NotRun => "Not run",
        _ => Check.Outcome.ToString(),
    };

    public string ExpectationDisplay => $"Expected: {Check.Expected}";

    public string ObservationDisplay => string.IsNullOrEmpty(Check.Detail)
        ? $"Observed: {Check.Observed}"
        : $"Observed: {Check.Observed} ({Check.Detail})";
}

/// <summary>One collision-category count from <c>preview_connect</c>.</summary>
public sealed class CollisionSummaryRow
{
    public CollisionSummaryRow(CollisionCategorySummary summary) => Summary = summary;

    public CollisionCategorySummary Summary { get; }

    public string Display => $"{Summary.Kind}: {Summary.Count}";
}

/// <summary>One representative collision from <c>preview_connect</c>.</summary>
public sealed class CollisionRow
{
    public CollisionRow(Collision collision) => Collision = collision;

    public Collision Collision { get; }

    public string Display => $"{Collision.Kind} — {Collision.RelativePath} — proposed: {Collision.ProposedAction}";
}

/// <summary>One representative proposed action from <c>preview_connect</c>.</summary>
public sealed class ProposedActionRow
{
    public ProposedActionRow(ProposedActionRecord action) => Action = action;

    public ProposedActionRecord Action { get; }

    public string Display => $"{Action.Action} — {Action.Description}";
}

/// <summary>One browsable item returned by <c>inspect_drive</c>.</summary>
public sealed class InspectItemRow
{
    public InspectItemRow(InspectItem item) => Item = item;

    public InspectItem Item { get; }

    public string Display =>
        $"{(Item.Kind == ItemKind.Directory ? "Directory" : "File")} {Item.Name} — item {Item.ItemId}, revision {Item.ItemRevision}";
}

/// <summary>
/// The setup wizard. Every value it shows comes from a real provider response
/// (<c>get_status</c>, <c>list_owners</c>, <c>list_buckets</c>,
/// <c>create_bucket</c>, <c>inspect_drive</c>, <c>begin_setup</c>,
/// <c>set_publication_credentials</c>, <c>preview_connect</c>, <c>connect</c>).
/// The only identifier this class generates is the workspace UUID used when
/// the inspection finds no existing workspace; it stays stable across
/// refreshes. No owner, bucket, workspace or connection identifier is
/// invented, and no credential material is kept after the protected request
/// is sent.
/// </summary>
public sealed partial class SetupViewModel : ObservableObject, IDisposable
{
    /// <summary>Sign in, bucket, folder/access, and review.</summary>
    public const int StepCount = 4;

    private readonly ProviderSession _session;
    private readonly MainViewModel _main;
    private readonly DispatcherQueue _dispatcher = DispatcherQueue.GetForCurrentThread();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly List<ModeChoice> _modeChoices;
    private CancellationTokenSource? _ownersRequest;
    private CancellationTokenSource? _bucketsRequest;
    private CancellationTokenSource? _inspectRequest;
    private string? _accountKey;
    private bool _accountObserved;
    private bool _disposed;
    private bool _isContinuing;
    private AuthenticationState _authenticationState = AuthenticationState.SignedOut;
    private IReadOnlyList<string>? _grantedScopes;
    private string? _accountNamespace;

    // Inspect evidence for the current owner/bucket.
    private bool _inspectValid;
    private RemoteBinding? _inspectedBinding;
    private Guid _workspaceId;

    // Durable setup reservation from begin_setup.
    private bool _setupValid;
    private Guid _connectionId;
    private PublicationProtectionContext? _protectionContext;

    // Publication credentials (writable mode only).
    private bool _credentialsStored;

    // Persisted connect preview.
    private bool _previewValid;
    private Guid _previewId;
    private PreviewConnectResult? _preview;

    // Private bucket creation feeding begin_setup provenance.
    private Guid? _createdBucketOperationId;
    private Bucket? _createdBucket;

    private bool _connected;
    private bool _capabilityEvidenceObserved;

    public SetupViewModel(ProviderSession session, MainViewModel main)
    {
        _session = session;
        _main = main;
        _modeChoices =
        [
            new ModeChoice
            {
                Mode = ConnectionMode.ReadOnly,
                Display = "Browse only",
                Description = "Open and download committed files. Local changes are never uploaded.",
            },
            new ModeChoice
            {
                Mode = ConnectionMode.Writable,
                Display = "Two-way sync",
                Description = "Keep local changes and your bucket in sync. Requires write permission and storage access keys.",
            },
        ];
        ResetWorkspaceIdentity();
        SelectedMode = _modeChoices[1];
        _session.StateChanged += OnSessionChanged;
        _main.PropertyChanged += OnMainPropertyChanged;
        _main.Connections.CollectionChanged += OnMainConnectionsChanged;
        UpdateStepText();
        OnPropertyChanged(nameof(StepProgressText));
        RefreshRepairConnections();
    }

    public ObservableCollection<OwnerViewModel> Owners { get; } = new();

    public ObservableCollection<Bucket> Buckets { get; } = new();

    public IReadOnlyList<ModeChoice> ModeChoices => _modeChoices;

    public ObservableCollection<InspectItemRow> InspectItems { get; } = new();

    public ObservableCollection<ProbeCheckRow> ProbeChecks { get; } = new();

    public ObservableCollection<CollisionSummaryRow> CollisionSummary { get; } = new();

    public ObservableCollection<CollisionRow> Collisions { get; } = new();

    public ObservableCollection<ProposedActionRow> ProposedActions { get; } = new();

    /// <summary>Writable connected drives eligible for replacement credential repair.</summary>
    public ObservableCollection<ConnectionViewModel> RepairConnections { get; } = new();

    [ObservableProperty]
    private ConnectionViewModel? _selectedRepairConnection;

    [ObservableProperty]
    private string _repairStatusText = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(
        nameof(IsAccountStepVisible), nameof(IsOwnerStepVisible),
        nameof(IsLocalStepVisible), nameof(IsReviewStepVisible),
        nameof(StepProgressText), nameof(ProgressValue))]
    private int _currentStep;

    [ObservableProperty]
    private string _stepTitle = string.Empty;

    [ObservableProperty]
    private string _stepDescription = string.Empty;

    [ObservableProperty]
    private string _statusText = string.Empty;

    [ObservableProperty]
    private string? _errorText;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(
        nameof(BackCommand), nameof(RefreshAccountCommand),
        nameof(LoadMoreOwnersCommand), nameof(LoadMoreBucketsCommand), nameof(CreateBucketCommand),
        nameof(InspectCommand), nameof(LoadMoreInspectItemsCommand), nameof(BeginSetupCommand),
        nameof(PreviewCommand), nameof(ConnectCommand))]
    private bool _isBusy;

    [ObservableProperty]
    private string _busyText = string.Empty;

    public XamlVisibility IsAccountStepVisible => StepVisible(0);
    public XamlVisibility IsOwnerStepVisible => StepVisible(1);
    public XamlVisibility IsLocalStepVisible => StepVisible(2);
    public XamlVisibility IsReviewStepVisible => StepVisible(3);
    public XamlVisibility IsCredentialsVisible => IsWritable && !NeedsWriteConsent && !_connected
        ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility IsRepairVisible => RepairConnections.Count != 0
        ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public bool RepairActionEnabled => !IsWorking
        && SelectedRepairConnection?.Status.Mode == ConnectionMode.Writable
        && _main.Account is { State: AuthenticationState.SignedIn };
    public XamlVisibility IsPublicHistoryConsentVisible => _preview is { Visibility: ProtocolVisibility.Public } && !_connected
        ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility IsCollisionReviewVisible => _previewValid && !_connected
        ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility IsCollisionConsentVisible => RequiresReview
        ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility IsSuccessVisible => _connected ? XamlVisibility.Visible : XamlVisibility.Collapsed;

    private XamlVisibility StepVisible(int step) => CurrentStep == step ? XamlVisibility.Visible : XamlVisibility.Collapsed;

    public string StepProgressText => _connected ? "All set" : $"Step {CurrentStep + 1} of {StepCount}";
    public double ProgressValue => _connected ? 100 : CurrentStep * 100.0 / StepCount;
    public bool IsComplete => _connected;
    public bool IsSetupWorking => _connected && _main.HasObservedStatus && _main.Connections.Any(row =>
        row.Status.ConnectionId == _connectionId && row.Status.LastError is null && row.Status.ConflictFiles == 0
        && row.Status.Capability is CapabilityState.Writable or CapabilityState.ReadOnly
        && row.Status.State is ConnectionState.UpToDate or ConnectionState.PendingUpload
            or ConnectionState.Uploading or ConnectionState.PublishingChanges or ConnectionState.Downloading);
    public bool IsWorking => IsBusy || _isContinuing || _main.IsBusy || _main.IsAccountCommandBusy || _main.IsStartingProvider;
    public bool CanEdit => !IsWorking;
    public bool CanGoBack => !IsWorking && !_connected && CurrentStep > 0;
    public bool HasError => !string.IsNullOrWhiteSpace(ErrorText);
    public bool PrimaryActionEnabled => CanContinue();
    public string PrimaryActionText => _main.IsLoginPending ? "Waiting for sign-in…" : CurrentStep switch
    {
        0 when !_main.IsConnected => "Connect to HF Drive",
        0 when !AccountReady => "Sign in with Hugging Face",
        0 when NeedsReadConsent => "Allow bucket access",
        2 when NeedsWriteConsent => "Allow write access",
        2 => "Check & review",
        3 when _connected => "Open HF Drive",
        3 when _preview is { Enable: true } => "Enable HFDrive",
        3 => "Connect",
        _ => "Continue",
    };
    public string AccountSummaryText => AccountReady
        ? $"Signed in as {_accountNamespace}"
        : _main.AccountStateText;
    public string ReviewBucketText => SelectedBucket is { } bucket ? $"{bucket.Namespace}/{bucket.Name}" : string.Empty;
    public string ReviewBucketUrlText => _preview is { } preview
        ? BucketWebUrl.For(preview.Binding.OwnerNamespace, preview.Binding.Bucket)
        : SelectedBucket is { } bucket ? BucketWebUrl.For(bucket) : string.Empty;
    public string ReviewFolderText => RootPathText.Trim();
    public string ReviewModeText => SelectedMode?.Display ?? string.Empty;
    public string ReviewOrdinaryFilesText => _preview is { } preview ? preview.OrdinaryFileCount.ToString() : string.Empty;
    public string PreviewSummaryText => _preview is { } preview
        ? $"{(preview.Enable ? "Enables HF Drive in this bucket" : "Connects to the existing HF Drive")}"
          + $" · {preview.OrdinaryFileCount} ordinary bucket files"
          + $" · {preview.ProposedActionCount} planned actions"
          + $" · {preview.CollisionSummary.Aggregate(0UL, (total, category) => total + category.Count)} collisions"
        : "Your files download when you open them in File Explorer.";

    /// <summary>Why the final action is unavailable for the accepted preview; empty when it is available.</summary>
    public string FinalActionBlockedReason
    {
        get
        {
            if (_preview is not { } preview || _connected) return string.Empty;
            if (preview.Enable && !IsWritable)
                return "This bucket has no HF Drive workspace yet, so enabling it needs Two-way sync. "
                    + "Choose Two-way sync on the previous step, or select a bucket that already has an HF Drive to browse it read-only.";
            if (preview.Visibility == ProtocolVisibility.Public && !PublicHistoryConsent)
                return "Confirm the public bucket disclosure above to continue.";
            return string.Empty;
        }
    }

    public bool HasFinalActionBlockedReason => FinalActionBlockedReason.Length != 0;

    public event EventHandler? Finished;

    partial void OnIsBusyChanged(bool value) => WizardStateChanged();
    partial void OnSelectedRepairConnectionChanged(ConnectionViewModel? value)
    {
        RepairStatusText = string.Empty;
        OnPropertyChanged(nameof(RepairActionEnabled));
    }
    partial void OnErrorTextChanged(string? value) => OnPropertyChanged(nameof(HasError));
    partial void OnReviewConsentChanged(bool value) => WizardStateChanged();
    partial void OnPublicHistoryConsentChanged(bool value) => WizardStateChanged();
    partial void OnIsOwnersLoadingChanged(bool value) => WizardStateChanged();
    partial void OnIsBucketsLoadingChanged(bool value) => WizardStateChanged();
    public XamlVisibility OwnerPagingVisibility => HasMoreOwners || IsOwnersLoading || Owners.Count == 0 ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility BucketPagingVisibility => HasMoreBuckets || IsBucketsLoading || (SelectedOwner is not null && Buckets.Count == 0) ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility InspectPagingVisibility => HasMoreInspectItems ? XamlVisibility.Visible : XamlVisibility.Collapsed;
    public XamlVisibility StorageCheckDetailsVisibility => _capabilityEvidenceObserved ? XamlVisibility.Visible : XamlVisibility.Collapsed;

    // ── Account ────────────────────────────────────────────────────

    [ObservableProperty]
    private string _accountStateText = "Account status has not been read from the provider.";

    [ObservableProperty]
    private string _accountDetailText = "No verified profile has been received from the provider.";

    /// <summary>The signed-in command surface is shared with the Account page.</summary>
    public MainViewModel Main => _main;

    // ── Owner and bucket ───────────────────────────────────────────

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreOwnersCommand))]
    private bool _hasMoreOwners;

    [ObservableProperty]
    private bool _isOwnersLoading;
    [ObservableProperty]
    private string _ownersEmptyText = "No owner identities have been received from the provider.";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreBucketsCommand))]
    private bool _hasMoreBuckets;

    [ObservableProperty]
    private bool _isBucketsLoading;

    [ObservableProperty]
    private string _bucketsEmptyText = "Select an owner to load its buckets.";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(InspectCommand), nameof(CreateBucketCommand))]
    private OwnerViewModel? _selectedOwner;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(InspectCommand))]
    private Bucket? _selectedBucket;

    [ObservableProperty]
    private string _selectedOwnerIdentityText = "No owner selected.";

    [ObservableProperty]
    private string _selectedBucketIdentityText = "No bucket selected.";

    [ObservableProperty]
    private string _newBucketName = string.Empty;

    [ObservableProperty]
    private string _selectedRegion = "Service default";

    public IReadOnlyList<string> RegionChoices { get; } = ["Service default", "us", "eu"];

    [ObservableProperty]
    private string _createdBucketText = "No private bucket has been created in this session.";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCreationError))]
    private string? _creationErrorText;

    public bool HasCreationError => !string.IsNullOrWhiteSpace(CreationErrorText);

    // ── Inspection ────────────────────────────────────────────────────────

    [ObservableProperty]
    private string _workspaceIdText = string.Empty;

    [ObservableProperty]
    private string _inspectStatusText = "No bucket has been inspected yet.";

    [ObservableProperty]
    private string _inspectItemsEmptyText = string.Empty;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(LoadMoreInspectItemsCommand))]
    private bool _hasMoreInspectItems;

    // ── Durable setup reservation ─────────────────────────────────────────

    [ObservableProperty]
    private string _setupStatusText = "No setup has been reserved yet.";

    // ── Publication credentials ───────────────────────────────────────────

    [ObservableProperty]
    private string _credentialsStatusText = "No supplemental publication credentials have been stored.";

    // ── Storage capability evidence (returned by connect) ─────────────────

    [ObservableProperty]
    private string _probeRunIdText = "No probe run identifier has been reported.";

    [ObservableProperty]
    private string _probeStatusText = "No storage checks have run for this setup.";

    [ObservableProperty]
    private string _probeCapabilityText = "Capability: not checked.";

    [ObservableProperty]
    private string _probeReportPathText = "Report path: none.";

    // ── Local root, mode and preview ──────────────────────────────────────

    [ObservableProperty]
    private string _rootPathText = string.Empty;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(PreviewCommand))]
    private ModeChoice _selectedMode = null!;

    [ObservableProperty]
    private string _previewStatusText = "No connect preview has been produced yet.";

    [ObservableProperty]
    private string _collisionSummaryEmptyText = string.Empty;

    // ── Review ────────────────────────────────────────────────────────────

    [ObservableProperty]
    private string _reviewText = "Nothing to review yet.";

    [ObservableProperty]
    private bool _requiresReview;

    [ObservableProperty]
    private bool _reviewConsent;

    /// <summary>
    /// Explicit consent for a public bucket: checked only after the disclosure
    /// was shown; <c>AcceptPublicHistory</c> is sent only while it is checked.
    /// </summary>
    [ObservableProperty]
    private bool _publicHistoryConsent;

    // ── Connect ───────────────────────────────────────────────────────────

    [ObservableProperty]
    private string _connectStatusText = "The folder has not been connected yet.";

    // ── Selection change handling ──────────────────────────────────────────

    partial void OnSelectedOwnerChanged(OwnerViewModel? value)
    {
        SelectedOwnerIdentityText = value is null
            ? "No owner selected."
            : $"Owner ID: {value.Owner.OwnerId} · kind: {value.Owner.OwnerKind} · namespace: {value.Owner.Namespace ?? "not reported"}";
        InvalidateFrom(1);
        if (value?.Owner.Namespace is not null && !_disposed)
            _ = LoadBucketsCoreAsync(null, true, _lifetime.Token);
    }

    partial void OnSelectedBucketChanged(Bucket? value)
    {
        SelectedBucketIdentityText = value is null
            ? "No bucket selected."
            : $"Bucket ID: {value.BucketId} · name: {value.Name} · namespace: {value.Namespace} · visibility: {value.Visibility}";
        if (_createdBucket is not null && value?.BucketId != _createdBucket.BucketId)
        {
            _createdBucketOperationId = null;
            CreatedBucketText = "A different bucket is now selected; the earlier creation is no longer this setup's provenance.";
        }
        InvalidateFrom(2);
    }

    partial void OnSelectedModeChanged(ModeChoice value)
    {
        // Credentials belong to the reserved connection, so they survive a mode
        // change; only the local preview is mode-specific.
        InvalidateFrom(5);
    }

    partial void OnRootPathTextChanged(string value) => InvalidateFrom(5);

    partial void OnCurrentStepChanged(int value)
    {
        UpdateStepText();
        StatusText = string.Empty;
        if (value == 1 && Owners.Count == 0 && AccountReady && !IsBusy)
            _ = LoadOwnersCoreAsync(null, true, _lifetime.Token);
        WizardStateChanged();
    }

    // ── Step transitions ───────────────────────────────────────────────────

    private static readonly string[] StepTitles =
    [
        "Your buckets, now in Explorer.",
        "Choose a bucket.",
        "Make yourself at home.",
        "Ready to connect?",
    ];

    private static readonly string[] StepDescriptions =
    [
        "Connect your Hugging Face account to bring your storage to Windows.",
        "Use a personal bucket or one from your organization.",
        "Choose where your drive appears and how you want to use it.",
        "Check your choices. Files download when you open them.",
    ];

    private void UpdateStepText()
    {
        int step = Math.Clamp(CurrentStep, 0, StepCount - 1);
        StepTitle = _connected ? "You're all set." : StepTitles[step];
        StepDescription = _connected ? "Your Hugging Face drive is ready in File Explorer." : StepDescriptions[step];
    }

    private bool IsWritable => SelectedMode?.Mode == ConnectionMode.Writable;
    private bool AccountReady => _authenticationState == AuthenticationState.SignedIn && _accountKey is not null;
    private bool NeedsReadConsent => AccountReady && _grantedScopes is not null
        && !_grantedScopes.Contains("read-repos") && !_grantedScopes.Contains("write-repos");
    private bool NeedsWriteConsent => IsWritable && AccountReady && _grantedScopes is not null
        && !_grantedScopes.Contains("write-repos");
    private bool NeedsCreateConsent => AccountReady && _grantedScopes is not null
        && !_grantedScopes.Contains("manage-repos");

    private bool CanContinue() => !_disposed && !IsWorking && !_main.IsLoginPending && (CurrentStep switch
    {
        0 => true,
        1 => _main.IsConnected && !IsOwnersLoading && !IsBucketsLoading
            && SelectedOwner?.Owner.Namespace is not null && SelectedBucket is not null,
        2 => _main.IsConnected && RootPathText.Trim().Length != 0,
        3 => _connected || (_main.IsConnected && CanConnect()),
        _ => false,
    });

    [RelayCommand(CanExecute = nameof(CanMoveBack))]
    private void Back()
    {
        ErrorText = null;
        StatusText = string.Empty;
        CurrentStep--;
    }

    private bool CanMoveBack() => CanGoBack;

    /// <summary>Runs the required provider stages without exposing their bookkeeping as wizard pages.</summary>
    public async Task ContinueAsync(string keyId, string secretKey)
    {
        if (!CanContinue()) return;
        _isContinuing = true;
        ErrorText = null;
        StatusText = string.Empty;
        WizardStateChanged();
        try
        {
            switch (CurrentStep)
            {
                case 0:
                    if (!_main.IsConnected)
                        await _main.ConnectCommand.ExecuteAsync(null).ConfigureAwait(true);
                    if (!_main.IsConnected)
                    {
                        ErrorText = _main.ErrorText ?? _main.ConnectionDetailText;
                        return;
                    }
                    if (_main.Account is { } account) ApplyAccount(account);
                    if (!AccountReady || NeedsReadConsent)
                        await RequestStorageLoginAsync(LoginFlow.Pkce, LoginPurpose.ReadStorage).ConfigureAwait(true);
                    if (AccountReady && !NeedsReadConsent) CurrentStep = 1;
                    break;
                case 1:
                    if (!_inspectValid) await InspectAsync(_lifetime.Token).ConfigureAwait(true);
                    if (!_inspectValid)
                    {
                        ErrorText ??= "The bucket contents could not be inspected. Select the bucket again and continue.";
                        return;
                    }
                    CurrentStep = 2;
                    break;
                case 2:
                    if (!Path.IsPathFullyQualified(RootPathText.Trim()))
                    {
                        ErrorText = "Choose a folder using its full Windows path.";
                        return;
                    }
                    if (NeedsWriteConsent)
                    {
                        await RequestStorageLoginAsync(LoginFlow.Pkce, LoginPurpose.WriteStorage).ConfigureAwait(true);
                        return;
                    }
                    if (!_setupValid) await BeginSetupAsync(_lifetime.Token).ConfigureAwait(true);
                    if (!_setupValid) return;
                    Directory.CreateDirectory(RootPathText.Trim());
                    if (!_previewValid) await PreviewAsync(_lifetime.Token).ConfigureAwait(true);
                    if (_previewValid) CurrentStep = 3;
                    break;
                case 3 when _connected:
                    Finished?.Invoke(this, EventArgs.Empty);
                    break;
                case 3:
                    if (IsWritable && (!_credentialsStored || keyId.Length != 0 || secretKey.Length != 0))
                    {
                        if (string.IsNullOrWhiteSpace(keyId) || string.IsNullOrEmpty(secretKey))
                        {
                            ErrorText = "Enter your Hugging Face storage access key and secret to enable two-way sync.";
                            return;
                        }
                        bool replacingCredentials = SetupCredentialReview.NeedsNewReview(_credentialsStored, _previewValid);
                        Task store = StoreCredentialsAsync(keyId.Trim(), secretKey);
                        keyId = secretKey = string.Empty;
                        await store.ConfigureAwait(true);
                        if (!_credentialsStored) return;
                        if (replacingCredentials)
                        {
                            // The provider invalidated the old consent ID.
                            // StoreCredentialsAsync has requested a fresh
                            // preview; the user must review it explicitly
                            // rather than connecting in this same click.
                            return;
                        }
                    }
                    await ConnectAsync(_lifetime.Token).ConfigureAwait(true);
                    break;
            }
        }
        catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
        catch (Exception ex) { ShowError(ex); }
        finally
        {
            keyId = secretKey = string.Empty;
            _isContinuing = false;
            if (!_disposed && CurrentStep == 1 && Owners.Count == 0 && AccountReady && !IsOwnersLoading)
                _ = LoadOwnersCoreAsync(null, true, _lifetime.Token);
            WizardStateChanged();
        }
    }

    [RelayCommand(CanExecute = nameof(CanUseDeviceLogin))]
    private Task UseDeviceLoginAsync() => RequestStorageLoginAsync(LoginFlow.Device,
        CurrentStep == 2 && IsWritable ? LoginPurpose.WriteStorage : LoginPurpose.ReadStorage);

    private bool CanUseDeviceLogin() => !IsWorking && _main.IsConnected && !_main.IsLoginPending;

    private async Task RequestStorageLoginAsync(LoginFlow flow, LoginPurpose purpose, string? organizationId = null)
    {
        await _main.SignInForStorageAsync(flow, purpose, _lifetime.Token, organizationId).ConfigureAwait(true);
        if (_disposed) return;
        if (_main.Account is { } account) ApplyAccount(account);
        if (!string.IsNullOrWhiteSpace(_main.ErrorText)) ErrorText = _main.ErrorText;
    }

    /// <summary>Starts an add-drive flow without deleting any durable setup, connection, or local file.</summary>
    public void StartNewSetup()
    {
        if (IsBusy || _isContinuing) return;
        InvalidateFrom(1);
        SelectedOwner = null;
        ResetWorkspaceIdentity();
        SelectedMode = _modeChoices[1];
        RootPathText = string.Empty;
        ErrorText = null;
        CreationErrorText = null;
        StatusText = string.Empty;
        CurrentStep = AccountReady && !NeedsReadConsent ? 1 : 0;
        SelectPersonalOwner();
        UpdateStepText();
        WizardStateChanged();
    }

    private string NextBlockedReason(int step) => step switch
    {
        0 => "Sign in to continue. Your existing local files are kept.",
        1 => "Choose a bucket, then continue to check its contents.",
        2 => "Choose a local folder to preview the connection.",
        3 => "Review the choices above before connecting.",
        _ => string.Empty,
    };

    private void WizardStateChanged()
    {
        BackCommand.NotifyCanExecuteChanged();
        RefreshAccountCommand.NotifyCanExecuteChanged();
        LoadMoreOwnersCommand.NotifyCanExecuteChanged();
        LoadMoreBucketsCommand.NotifyCanExecuteChanged();
        CreateBucketCommand.NotifyCanExecuteChanged();
        InspectCommand.NotifyCanExecuteChanged();
        LoadMoreInspectItemsCommand.NotifyCanExecuteChanged();
        BeginSetupCommand.NotifyCanExecuteChanged();
        PreviewCommand.NotifyCanExecuteChanged();
        ConnectCommand.NotifyCanExecuteChanged();
        UseDeviceLoginCommand.NotifyCanExecuteChanged();
        OnPropertyChanged(nameof(IsWorking));
        OnPropertyChanged(nameof(CanEdit));
        OnPropertyChanged(nameof(CanGoBack));
        OnPropertyChanged(nameof(PrimaryActionEnabled));
        OnPropertyChanged(nameof(PrimaryActionText));
        OnPropertyChanged(nameof(IsCredentialsVisible));
        OnPropertyChanged(nameof(RepairActionEnabled));
        OnPropertyChanged(nameof(IsPublicHistoryConsentVisible));
        OnPropertyChanged(nameof(IsCollisionReviewVisible));
        OnPropertyChanged(nameof(IsCollisionConsentVisible));
        OnPropertyChanged(nameof(IsSuccessVisible));
        OnPropertyChanged(nameof(IsComplete));
        OnPropertyChanged(nameof(IsSetupWorking));
        OnPropertyChanged(nameof(ProgressValue));
        OnPropertyChanged(nameof(StepProgressText));
        OnPropertyChanged(nameof(AccountSummaryText));
        OnPropertyChanged(nameof(ReviewBucketText));
        OnPropertyChanged(nameof(ReviewBucketUrlText));
        OnPropertyChanged(nameof(ReviewFolderText));
        OnPropertyChanged(nameof(ReviewModeText));
        OnPropertyChanged(nameof(ReviewOrdinaryFilesText));
        OnPropertyChanged(nameof(PreviewSummaryText));
        OnPropertyChanged(nameof(FinalActionBlockedReason));
        OnPropertyChanged(nameof(HasFinalActionBlockedReason));
        OnPropertyChanged(nameof(OwnerPagingVisibility));
        OnPropertyChanged(nameof(BucketPagingVisibility));
        OnPropertyChanged(nameof(InspectPagingVisibility));
        OnPropertyChanged(nameof(StorageCheckDetailsVisibility));
    }

    /// <summary>Clears every wizard result from <paramref name="step"/> onward.</summary>
    private void InvalidateFrom(int step)
    {
        if (_disposed) return;
        if (step <= 1)
        {
            Buckets.Clear();
            SelectedBucket = null;
            _createdBucket = null;
            _createdBucketOperationId = null;
            CreatedBucketText = "No private bucket has been created in this session.";
            _bucketsCursor = null;
            HasMoreBuckets = false;
            BucketsEmptyText = "Select an owner to load its buckets.";
        }
        if (step <= 2)
        {
            _inspectValid = false;
            _inspectedBinding = null;
            InspectStatusText = "No bucket has been inspected yet.";
            InspectItems.Clear();
            InspectItemsEmptyText = string.Empty;
            _inspectCursor = null;
            HasMoreInspectItems = false;
        }
        if (step <= 3)
        {
            _setupValid = false;
            _connectionId = Guid.Empty;
            _protectionContext = null;
            SetupStatusText = "No setup has been reserved yet.";
        }
        if (step <= 4)
        {
            _credentialsStored = false;
            CredentialsStatusText = "No supplemental publication credentials have been stored.";
        }
        if (step <= 5)
        {
            _previewValid = false;
            _previewId = Guid.Empty;
            _preview = null;
            PreviewStatusText = "No connect preview has been produced yet.";
            CollisionSummary.Clear();
            Collisions.Clear();
            ProposedActions.Clear();
            CollisionSummaryEmptyText = string.Empty;
        }
        if (step <= 6)
        {
            RequiresReview = false;
            ReviewConsent = false;
            PublicHistoryConsent = false;
            ReviewText = "Nothing to review yet.";
        }
        if (step <= 7)
        {
            _connected = false;
            ConnectStatusText = "The folder has not been connected yet.";
            _capabilityEvidenceObserved = false;
            ProbeChecks.Clear();
            ProbeRunIdText = "No probe run identifier has been reported.";
            ProbeStatusText = "No storage checks have run for this setup.";
            ProbeCapabilityText = "Capability: not checked.";
            ProbeReportPathText = "Report path: none.";
        }
        WizardStateChanged();
    }

    // ── Stale-response suppression ─────────────────────────────────────────

    private (long Generation, string? AccountKey) BeginScope() => (_session.Generation, _accountKey);

    private bool IsScopeStale((long Generation, string? AccountKey) scope) =>
        _disposed || scope.Generation != _session.Generation || scope.AccountKey != _accountKey;

    // ── Account status ─────────────────────────────────────────────

    [RelayCommand]
    private Task RefreshAccountAsync(CancellationToken cancellationToken) => RefreshAccountCoreAsync(cancellationToken);

    private async Task RefreshAccountCoreAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        IsBusy = true;
        BusyText = "Reading account status…";
        ErrorText = null;
        try
        {
            GetStatusResult status = await _session
                .SendAsync(Commands.GetStatus, new GetStatusRequest(), request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            ApplyAccount(status.Account);
            StatusText = "Account status refreshed from the provider.";
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            IsBusy = false;
            BusyText = string.Empty;
            AdvanceAfterSignIn();
            WizardStateChanged();
        }
    }

    private void ApplyAccount(AccountStatus account)
    {
        string? key = account.Profile?.AccountKey
            ?? (account.State == AuthenticationState.SigningIn ? _accountKey : null);
        if (_accountObserved && key != _accountKey)
        {
            // A different person (or sign-out) invalidates every selection that
            // was made for the previous account identity.
            ResetWizardForAccountChange();
        }
        _accountObserved = true;
        _accountKey = key;
        _authenticationState = account.State;
        if (account.Profile is { } currentProfile)
        {
            _grantedScopes = currentProfile.GrantedScopes;
            _accountNamespace = currentProfile.Namespace;
        }
        else if (account.State != AuthenticationState.SigningIn)
        {
            _grantedScopes = null;
            _accountNamespace = null;
        }
        AccountStateText = account.State switch
        {
            AuthenticationState.SignedOut => "Not signed in.",
            AuthenticationState.SigningIn => "Waiting for authorization.",
            AuthenticationState.SignedIn => $"Signed in as {account.Profile?.DisplayName} ({account.Profile?.Namespace}).",
            AuthenticationState.NeedsSignIn => "Sign-in required. Existing local work is retained.",
            _ => account.State.ToString(),
        };
        AccountDetailText = account.Profile is { } profile
            ? $"Account key: {profile.AccountKey}\nIssuer: {profile.Issuer}\nSubject: {profile.Subject}\nNamespace: {profile.Namespace}\n"
              + $"Granted scopes: {(profile.GrantedScopes is { Count: > 0 } scopes ? string.Join(" ", scopes) : "not reported")}"
            : "No verified profile has been received from the provider.";
        if (account.LastError is { } error)
            ErrorText = $"{error.Code}: {error.Message}";
        else if (AccountReady && CurrentStep == 0)
            ErrorText = null;
        AdvanceAfterSignIn();
        WizardStateChanged();
    }

    private void AdvanceAfterSignIn()
    {
        if (CurrentStep == 0 && AccountReady && !NeedsReadConsent && !_main.IsLoginPending)
            CurrentStep = 1;
        if (CurrentStep == 1 && Owners.Count == 0 && AccountReady && !IsBusy && !IsOwnersLoading)
            _ = LoadOwnersCoreAsync(null, true, _lifetime.Token);
    }

    private void SelectPersonalOwner()
    {
        if (SelectedOwner is not null) return;
        SelectedOwner = Owners.FirstOrDefault(owner => owner.Owner.Namespace == _accountNamespace)
            ?? (Owners.Count == 1 ? Owners[0] : null);
    }

    private void ResetWizardForAccountChange()
    {
        _ownersRequest?.Cancel();
        _bucketsRequest?.Cancel();
        _inspectRequest?.Cancel();
        Owners.Clear();
        _ownersCursor = null;
        HasMoreOwners = false;
        OwnersEmptyText = "Sign in to load verified personal and organization owners.";
        SelectedOwner = null;
        RootPathText = string.Empty;
        CurrentStep = 0;
        InvalidateFrom(1);
        ResetWorkspaceIdentity();
        StatusText = "The signed-in account changed; the setup wizard state was reset.";
    }

    // ── Owners and buckets ─────────────────────────────────────────

    private string? _ownersCursor;
    private string? _bucketsCursor;
    private string? _inspectCursor;

    [RelayCommand(CanExecute = nameof(CanLoadMoreOwners))]
    private Task LoadMoreOwnersAsync(CancellationToken cancellationToken) => LoadOwnersCoreAsync(_ownersCursor, false, cancellationToken);

    private bool CanLoadMoreOwners() => !IsBusy && HasMoreOwners;

    private async Task LoadOwnersCoreAsync(string? cursor, bool replace, CancellationToken cancellationToken)
    {
        if ((!replace && IsOwnersLoading) || (replace && IsBusy)) return;
        var scope = BeginScope();
        string? requestedFor = scope.AccountKey;
        if (replace) _ownersRequest?.Cancel();
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        _ownersRequest = request;
        IsOwnersLoading = true;
        try
        {
            ListOwnersResult page = await _session
                .SendAsync(Commands.ListOwners, new ListOwnersRequest { Cursor = cursor, Limit = ProtocolConstants.MaxPageLimit }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope) || (replace && !ReferenceEquals(request, _ownersRequest))) return;
            if (replace) Owners.Clear();
            foreach (Owner owner in page.Items) Owners.Add(new OwnerViewModel(owner));
            _ownersCursor = page.NextCursor;
            HasMoreOwners = page.NextCursor is not null;
            OwnersEmptyText = Owners.Count == 0
                ? (requestedFor is null ? "Sign in to load verified owners." : "The provider reported no verified owners.")
                : string.Empty;
            SelectPersonalOwner();
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            if (ReferenceEquals(request, _ownersRequest))
            {
                _ownersRequest = null;
                IsOwnersLoading = false;
            }
            WizardStateChanged();
        }
    }

    [RelayCommand(CanExecute = nameof(CanLoadMoreBuckets))]
    private Task LoadMoreBucketsAsync(CancellationToken cancellationToken) => LoadBucketsCoreAsync(_bucketsCursor, false, cancellationToken);

    private bool CanLoadMoreBuckets() => !IsBusy && HasMoreBuckets;

    private async Task LoadBucketsCoreAsync(string? cursor, bool replace, CancellationToken cancellationToken)
    {
        string? ownerNamespace = SelectedOwner?.Owner.Namespace;
        if (ownerNamespace is null || (!replace && IsBucketsLoading) || (replace && IsBusy)) return;
        var scope = BeginScope();
        var ownerIdentity = (SelectedOwner!.Owner.OwnerId, ownerNamespace);
        if (replace) _bucketsRequest?.Cancel();
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        _bucketsRequest = request;
        IsBucketsLoading = true;
        try
        {
            ListBucketsResult page = await _session
                .SendAsync(Commands.ListBuckets, new ListBucketsRequest
                {
                    OwnerNamespace = ownerNamespace,
                    Cursor = cursor,
                    Limit = ProtocolConstants.MaxPageLimit,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope) || (replace && !ReferenceEquals(request, _bucketsRequest))) return;
            if (ownerIdentity != (SelectedOwner?.Owner.OwnerId, SelectedOwner?.Owner.Namespace)) return;
            if (replace) Buckets.Clear();
            foreach (Bucket bucket in page.Items) Buckets.Add(bucket);
            _bucketsCursor = page.NextCursor;
            HasMoreBuckets = page.NextCursor is not null;
            BucketsEmptyText = Buckets.Count == 0
                ? "The provider reported no buckets for this owner."
                : string.Empty;
            if (SelectedBucket is null && Buckets.Count == 1 && !HasMoreBuckets)
                SelectedBucket = Buckets[0];
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            if (ReferenceEquals(request, _bucketsRequest))
            {
                _bucketsRequest = null;
                IsBucketsLoading = false;
            }
            WizardStateChanged();
        }
    }

    [RelayCommand(CanExecute = nameof(CanCreateBucket))]
    private async Task CreateBucketAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        OwnerViewModel? owner = SelectedOwner;
        if (owner?.Owner.Namespace is not { } ownerNamespace) return;
        string bucketName = NewBucketName.Trim();
        if (bucketName.Length == 0) return;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        IsBusy = true;
        BusyText = $"Creating private bucket {bucketName}…";
        ErrorText = null;
        CreationErrorText = null;
        try
        {
            if (NeedsCreateConsent)
            {
                StatusText = "Allow Manage repositories in Hugging Face, then select Create private bucket again.";
                string? organizationId = owner.Owner.OwnerKind == OwnerKind.Organization ? owner.Owner.OwnerId : null;
                await RequestStorageLoginAsync(LoginFlow.Pkce, LoginPurpose.CreateStorage, organizationId).ConfigureAwait(true);
                if (!string.IsNullOrWhiteSpace(ErrorText))
                {
                    CreationErrorText = $"Bucket creation authorization failed: {ErrorText}";
                    ErrorText = null;
                    StatusText = "Private bucket creation was not authorized.";
                }
                return;
            }

            Guid operationId = Guid.NewGuid();
            CreateBucketResult result = await _session
                .SendAsync(Commands.CreateBucket, new CreateBucketRequest
                {
                    OperationId = operationId,
                    OwnerId = owner.Owner.OwnerId,
                    OwnerKind = owner.Owner.OwnerKind,
                    OwnerNamespace = ownerNamespace,
                    BucketName = bucketName,
                    Region = SelectedRegion is "us" or "eu" ? SelectedRegion : null,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            _createdBucket = result.Bucket;
            _createdBucketOperationId = operationId;
            if (!Buckets.Any(existing => existing.BucketId == result.Bucket.BucketId))
                Buckets.Add(result.Bucket);
            SelectedBucket = result.Bucket;
            NewBucketName = string.Empty;
            CreatedBucketText = result.Completed
                ? $"Created private bucket {result.Bucket.Name} (ID {result.Bucket.BucketId}) with creation operation {operationId}."
                : $"Bucket creation did not complete fully. The provider recorded the created resources under operation {operationId}; created resources remain visible and this setup cannot proceed until creation completes.";
            if (!result.Completed)
            {
                _createdBucketOperationId = null;
                CreationErrorText = "The provider did not complete bucket creation; the partial creation is recorded in the setup intent.";
            }
            StatusText = result.Completed ? "Private bucket creation finished." : "Private bucket creation needs attention.";
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope))
            {
                string message = ErrorMessage(ex);
                CreationErrorText = ex is ProtocolException protocol && protocol.Error.Code == ProtocolErrorCode.PermissionDenied
                    ? $"Hugging Face denied bucket creation for {ownerNamespace}. Your account needs Manage repositories consent and permission to create buckets for this owner. No bucket was created. ({message})"
                    : $"Bucket creation failed: {message}";
                StatusText = "Private bucket creation failed.";
            }
        }
        finally
        {
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanCreateBucket() =>
        !IsBusy && SelectedOwner?.Owner.Namespace is not null && NewBucketName.Trim().Length != 0;

    partial void OnNewBucketNameChanged(string value)
    {
        CreationErrorText = null;
        WizardStateChanged();
    }

    // ── Inspection ─────────────────────────────────────────────────

    [RelayCommand(CanExecute = nameof(CanInspect))]
    private async Task InspectAsync(CancellationToken cancellationToken)
    {
        if (IsBusy) return;
        if (!TryBuildLocation(out RemoteLocation location, out string? validationError))
        {
            ErrorText = validationError;
            return;
        }
        var scope = BeginScope();
        var locationKey = (location.OwnerId, location.BucketId);
        _inspectRequest?.Cancel();
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        _inspectRequest = request;
        IsBusy = true;
        BusyText = "Inspecting the bucket…";
        ErrorText = null;
        try
        {
            InspectDriveResult result = await _session
                .SendAsync(Commands.InspectDrive, new InspectDriveRequest
                {
                    ConnectionId = null,
                    Location = location,
                    Cursor = null,
                    Limit = ProtocolConstants.MaxPageLimit,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope) || !ReferenceEquals(request, _inspectRequest)) return;
            if (locationKey != (SelectedOwner?.Owner.OwnerId, SelectedBucket?.BucketId)) return;
            ApplyInspection(result);
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            if (ReferenceEquals(request, _inspectRequest)) _inspectRequest = null;
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanInspect() => !IsBusy && SelectedOwner?.Owner.Namespace is not null && SelectedBucket is not null;

    private bool TryBuildLocation(out RemoteLocation location, out string? validationError)
    {
        location = null!;
        validationError = null;
        OwnerViewModel? owner = SelectedOwner;
        Bucket? bucket = SelectedBucket;
        if (owner?.Owner.Namespace is not { } ownerNamespace)
        {
            validationError = "Select an owner with a canonical namespace before inspecting.";
            return false;
        }
        if (bucket is null)
        {
            validationError = "Select a bucket before inspecting.";
            return false;
        }
        location = new RemoteLocation
        {
            OwnerNamespace = ownerNamespace,
            OwnerId = owner.Owner.OwnerId,
            OwnerKind = owner.Owner.OwnerKind,
            Bucket = bucket.Name,
            BucketId = bucket.BucketId,
        };
        return true;
    }

    private void ApplyInspection(InspectDriveResult result)
    {
        _inspectedBinding = result.Binding;
        _inspectCursor = result.NextCursor;
        HasMoreInspectItems = result.NextCursor is not null;
        InspectItems.Clear();
        foreach (InspectItem item in result.Items) InspectItems.Add(new InspectItemRow(item));
        InspectItemsEmptyText = InspectItems.Count == 0 ? "The provider returned no item records for this bucket." : string.Empty;

        var summary = new List<string>();
        if (result.IsManagedDrive)
        {
            summary.Add("An HF Drive workspace already exists in this bucket; continuing connects it.");
            if (result.Binding is { } binding)
                summary.Add(
                    $"Workspace identity: owner {binding.OwnerId} ({binding.OwnerKind}, {binding.OwnerNamespace}), "
                    + $"bucket {binding.Bucket} (ID {binding.BucketId}), workspace {binding.WorkspaceId}.");
            summary.Add(result.HeadGeneration is { } generation
                ? $"Remote HEAD generation: {generation}."
                : "No HEAD generation was reported for this workspace.");
            WorkspaceIdText = result.Binding is { } discovered
                ? $"Workspace ID: {discovered.WorkspaceId} (discovered by the inspection)."
                : $"Workspace ID: {_workspaceId} (generated for this setup; the inspection reported no workspace identity).";
        }
        else if (result.PrefixEmpty)
        {
            summary.Add("The bucket is empty. Enabling HF Drive adds only its control workspace under .hfdrive/; the first file you add appears at its ordinary bucket path.");
            WorkspaceIdText = GeneratedWorkspaceIdText;
        }
        else
        {
            summary.Add("The bucket contains ordinary files and no HF Drive workspace yet.");
            summary.Add("Enabling HF Drive adopts the existing files in place: their keys and bytes are kept, never moved or re-uploaded.");
            WorkspaceIdText = GeneratedWorkspaceIdText;
        }
        InspectStatusText = string.Join("\n", summary);
        _inspectValid = true;
        ErrorText = null;
        StatusText = "Inspection finished.";
        WizardStateChanged();
    }

    [RelayCommand(CanExecute = nameof(CanLoadMoreInspectItems))]
    private async Task LoadMoreInspectItemsAsync(CancellationToken cancellationToken)
    {
        if (IsBusy || !_inspectValid || _inspectCursor is not { } cursor) return;
        if (!TryBuildLocation(out RemoteLocation location, out _)) return;
        var scope = BeginScope();
        _inspectRequest?.Cancel();
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        _inspectRequest = request;
        IsBusy = true;
        BusyText = "Loading more item records…";
        try
        {
            InspectDriveResult result = await _session
                .SendAsync(Commands.InspectDrive, new InspectDriveRequest
                {
                    ConnectionId = null,
                    Location = location,
                    Cursor = cursor,
                    Limit = ProtocolConstants.MaxPageLimit,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope) || !ReferenceEquals(request, _inspectRequest)) return;
            foreach (InspectItem item in result.Items) InspectItems.Add(new InspectItemRow(item));
            _inspectCursor = result.NextCursor;
            HasMoreInspectItems = result.NextCursor is not null;
            InspectItemsEmptyText = InspectItems.Count == 0 ? "The provider returned no item records for this bucket." : string.Empty;
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            if (ReferenceEquals(request, _inspectRequest)) _inspectRequest = null;
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanLoadMoreInspectItems() => !IsBusy && HasMoreInspectItems;

    /// <summary>
    /// One generated workspace identity per wizard session, reused across
    /// inspection refreshes so a reviewed identity never changes underneath the
    /// user. Only a fresh setup or a different account starts a new one.
    /// </summary>
    private void ResetWorkspaceIdentity()
    {
        _workspaceId = Guid.NewGuid();
        WorkspaceIdText = GeneratedWorkspaceIdText;
    }

    private string GeneratedWorkspaceIdText =>
        $"Workspace ID: {_workspaceId} (generated for this setup; the provider creates the workspace when HF Drive is enabled).";

    // ── Durable setup reservation ─────────────────────────────────────────

    [RelayCommand(CanExecute = nameof(CanBeginSetup))]
    private async Task BeginSetupAsync(CancellationToken cancellationToken)
    {
        if (!CanBeginSetup()) return;
        if (_accountKey is not { } accountKey)
        {
            ErrorText = "The provider has not reported a signed-in account; refresh the account step first.";
            return;
        }
        if (!TryBuildBinding(out RemoteBinding binding, out string? validationError))
        {
            ErrorText = validationError;
            return;
        }
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        IsBusy = true;
        BusyText = "Reserving the setup in the provider…";
        ErrorText = null;
        try
        {
            BeginSetupResult result = await _session
                .SendAsync(Commands.BeginSetup, new BeginSetupRequest
                {
                    OperationId = Guid.NewGuid(),
                    AccountKey = accountKey,
                    Binding = binding,
                    BucketCreationOperationId = _createdBucketOperationId,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            _connectionId = result.ConnectionId;
            _protectionContext = result.ProtectionContext;
            _setupValid = true;
            PublicationProtectionContext context = result.ProtectionContext;
            SetupStatusText =
                $"Setup reserved.\nSetup ID: {result.SetupId}\nReserved connection ID: {result.ConnectionId}\n"
                + $"Binding: owner {result.Binding.OwnerId} ({result.Binding.OwnerKind}, {result.Binding.OwnerNamespace}), "
                + $"bucket {result.Binding.Bucket} (ID {result.Binding.BucketId}), workspace {result.Binding.WorkspaceId}\n"
                + $"Bucket web: {BucketWebUrl.For(result.Binding.OwnerNamespace, result.Binding.Bucket)}\n"
                + $"Protection context (nonsecret confirmation only): connection {context.ConnectionId}, account {context.AccountKey}, "
                + $"issuer {context.Issuer}, subject {context.Subject}, owner {context.OwnerId} ({context.OwnerKind}), "
                + $"bucket {context.BucketId}, workspace {context.WorkspaceId}, provider control namespace evidence \"{context.Prefix}\".";
            StatusText = "Setup reserved durably in the provider.";
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanBeginSetup() => !IsBusy && _inspectValid && AccountReady;

    /// <summary>
    /// The discovered binding when the inspection found an existing workspace;
    /// otherwise the reviewed location plus the one stable generated workspace
    /// identity, which the provider creates only at the final action.
    /// </summary>
    private bool TryBuildBinding(out RemoteBinding binding, out string? validationError)
    {
        binding = null!;
        validationError = null;
        if (_inspectedBinding is { } inspected)
        {
            binding = inspected;
            return true;
        }
        if (!TryBuildLocation(out RemoteLocation location, out validationError))
            return false;
        binding = new RemoteBinding
        {
            OwnerNamespace = location.OwnerNamespace,
            OwnerId = location.OwnerId,
            OwnerKind = location.OwnerKind,
            Bucket = location.Bucket,
            BucketId = location.BucketId,
            WorkspaceId = _workspaceId,
        };
        return true;
    }

    // ── Supplemental publication credentials ──────────────────────────────

    /// <summary>
    /// Protects the form input and sends it to the provider. The caller clears
    /// the input fields immediately. The DPAPI ciphertext is never displayed,
    /// stored in this view model or logged. Immutable .NET strings cannot be
    /// guaranteed erased; their lifetime is only minimized.
    /// </summary>
    public async Task StoreCredentialsAsync(string keyId, string secretKey)
    {
        if (IsBusy || !_setupValid || _protectionContext is not { } context) return;
        var scope = BeginScope();
        // The first pair is fenced into the existing review for the fast path.
        // Replacing a denied pair invalidates that consent ID, so after the
        // protected write we must obtain and present a fresh review.
        bool credentialsWereStored = _credentialsStored;
        bool refreshReplacedReview = SetupCredentialReview.NeedsNewReview(credentialsWereStored, _previewValid);
        bool currentAttemptStored = false;
        IsBusy = true;
        BusyText = "Protecting and storing the publication credentials…";
        ErrorText = null;
        try
        {
            Guid operationId = Guid.NewGuid();
            SetPublicationCredentialsRequest request =
                PublicationCredentialProtection.CreateRequest(context, operationId, keyId, secretKey);
            keyId = secretKey = string.Empty;
            SetPublicationCredentialsResult result = await _session
                .SendAsync(Commands.SetPublicationCredentials, request, _lifetime.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            currentAttemptStored = result.Stored;
            _credentialsStored = SetupCredentialReview.CredentialsAfterStorageAttempt(
                credentialsWereStored, currentAttemptStored);
            CredentialsStatusText = result.Stored
                ? $"Supplemental publication credentials stored for connection {context.ConnectionId}. Capability: {result.Capability}. The ciphertext is never displayed."
                : "The provider did not store the protected credential record.";
            StatusText = result.Stored ? "Publication credentials stored." : "Publication credentials were not stored.";
            if (result.Stored && refreshReplacedReview)
                InvalidateFrom(5);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
        if (SetupCredentialReview.ShouldRefreshReview(refreshReplacedReview, currentAttemptStored)
            && _setupValid && !IsScopeStale(scope))
        {
            await PreviewAsync(_lifetime.Token).ConfigureAwait(true);
            if (_previewValid)
                StatusText = "Replacement credentials stored. Review the refreshed preview before connecting.";
        }
    }

    /// <summary>
    /// Stages a brand-new protected pair on an existing writable drive, then
    /// invokes the provider's fresh verification/probe repair on that same
    /// drive. No second setup reservation, preview, root admission or remote
    /// prefix admission is involved. The old pair remains active until the
    /// provider's guarded repair commit succeeds.
    /// </summary>
    public async Task<RepairStorageResult?> RepairStorageAsync(
        ConnectionStatus target, string keyId, string secretKey)
    {
        if (IsBusy || target.Mode != ConnectionMode.Writable) return null;
        ConnectionViewModel? current = _main.Connections.FirstOrDefault(candidate =>
            candidate.Status.ConnectionId == target.ConnectionId
            && candidate.Status.Mode == ConnectionMode.Writable);
        if (current is null)
        {
            ErrorText = "The selected writable drive is no longer connected. Refresh its status before replacing credentials.";
            return null;
        }
        target = current.Status;
        if (_main.Account is not { State: AuthenticationState.SignedIn, Profile: { } profile })
        {
            ErrorText = "Sign in before replacing storage credentials.";
            return null;
        }
        if (string.IsNullOrWhiteSpace(keyId) || string.IsNullOrEmpty(secretKey))
        {
            ErrorText = "Enter the replacement Hugging Face storage access key and secret.";
            return null;
        }

        var scope = BeginScope();
        IsBusy = true;
        BusyText = "Verifying replacement storage credentials…";
        ErrorText = null;
        RepairStatusText = string.Empty;
        WizardStateChanged();
        try
        {
            var context = new PublicationProtectionContext
            {
                ConnectionId = target.ConnectionId,
                AccountKey = profile.AccountKey,
                Issuer = profile.Issuer,
                Subject = profile.Subject,
                OwnerId = target.Owner.OwnerId,
                OwnerKind = target.Owner.OwnerKind,
                BucketId = target.Bucket.BucketId,
                WorkspaceId = target.WorkspaceId,
                Prefix = ".hfdrive",
            };
            Guid stagingOperation = Guid.NewGuid();
            SetPublicationCredentialsRequest staged =
                PublicationCredentialProtection.CreateRequest(context, stagingOperation, keyId, secretKey);
            keyId = secretKey = string.Empty;
            RepairStorageResult? repaired = await SetupCredentialReview
                .StageAndVerifyReplacementAsync<RepairStorageResult>(
                    async () =>
                    {
                        SetPublicationCredentialsResult stored = await _session
                            .SendAsync(Commands.SetPublicationCredentials, staged, _lifetime.Token)
                            .ConfigureAwait(true);
                        return stored.Stored && !IsScopeStale(scope);
                    },
                    async () =>
                    {
                        if (IsScopeStale(scope)) return null;
                        return await _session.SendAsync(Commands.RepairStorage, new RepairStorageRequest
                        {
                            OperationId = Guid.NewGuid(),
                            ConnectionId = target.ConnectionId,
                            CredentialsFromConnectionId = target.ConnectionId,
                            StagingOperationId = stagingOperation,
                        }, _lifetime.Token).ConfigureAwait(true);
                    })
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return null;
            if (repaired is null)
            {
                ErrorText = "The provider did not stage the replacement credentials; the existing pair was preserved.";
                return null;
            }
            RepairStatusText = repaired.Repaired
                ? "Replacement storage credentials verified and connected."
                : "Replacement credentials were saved, but the drive has not reconnected.";
            StatusText = RepairStatusText;
            await RefreshSharedStatusAsync(_lifetime.Token).ConfigureAwait(true);
            return repaired;
        }
        catch (OperationCanceledException) { return null; }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
            return null;
        }
        finally
        {
            keyId = secretKey = string.Empty;
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    // ── Storage capability evidence (returned by connect) ─────────────────

    /// <summary>
    /// Fills the storage check details from the post-consent capability
    /// evidence the provider attached to the connect result. The provider runs
    /// the checks after the final consent; none run before the preview.
    /// </summary>
    private void ApplyCapabilityEvidence(ProbeStorageResult evidence)
    {
        _capabilityEvidenceObserved = true;
        ProbeChecks.Clear();
        foreach (ProbeCheck check in evidence.Checks) ProbeChecks.Add(new ProbeCheckRow(check));
        ProbeRunIdText = $"Probe run ID: {evidence.RunId}";
        ProbeCapabilityText = $"Capability after the checks: {evidence.Capability}";
        ProbeReportPathText = string.IsNullOrEmpty(evidence.ReportPath)
            ? "Report path: the provider did not report one."
            : $"Report path: {evidence.ReportPath}";
        bool allPassed = evidence.Checks.Count != 0 && evidence.Checks.All(check => check.Outcome == ProbeOutcome.Passed);
        ProbeStatusText = allPassed
            ? "All capability checks passed."
            : "The capability checks did not all pass; expand the details above for each expectation and observation.";
        OnPropertyChanged(nameof(StorageCheckDetailsVisibility));
    }

    // ── Local root, mode and preview ──────────────────────────────────────

    [RelayCommand(CanExecute = nameof(CanPreview))]
    private async Task PreviewAsync(CancellationToken cancellationToken)
    {
        if (IsBusy || !_setupValid) return;
        string rootPath = RootPathText.Trim();
        if (rootPath.Length == 0)
        {
            ErrorText = "Enter the absolute local folder to synchronize.";
            return;
        }
        if (!Path.IsPathRooted(rootPath))
        {
            ErrorText = "The local folder must be an absolute path.";
            return;
        }
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        IsBusy = true;
        BusyText = "Scanning the local folder and building the connect preview…";
        ErrorText = null;
        try
        {
            PreviewConnectResult result = await _session
                .SendAsync(Commands.PreviewConnect, new PreviewConnectRequest
                {
                    OperationId = Guid.NewGuid(),
                    ConnectionId = _connectionId,
                    RootPath = rootPath,
                    Mode = SelectedMode.Mode,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            if (result.ConnectionId != _connectionId)
            {
                ErrorText = "The provider returned a preview for a different reserved connection; the preview was discarded.";
                return;
            }
            ApplyPreview(result);
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanPreview() => !IsBusy && _setupValid && RootPathText.Trim().Length != 0;

    private void ApplyPreview(PreviewConnectResult result)
    {
        _preview = result;
        _previewId = result.PreviewId;
        _previewValid = true;
        RequiresReview = result.RequiresReview;
        ReviewConsent = false;
        PublicHistoryConsent = false;

        CollisionSummary.Clear();
        foreach (CollisionCategorySummary summary in result.CollisionSummary) CollisionSummary.Add(new CollisionSummaryRow(summary));
        Collisions.Clear();
        foreach (Collision collision in result.Collisions) Collisions.Add(new CollisionRow(collision));
        ProposedActions.Clear();
        foreach (ProposedActionRecord action in result.ProposedActions) ProposedActions.Add(new ProposedActionRow(action));
        CollisionSummaryEmptyText = result.CollisionSummary.Count == 0
            ? "The preview recorded no collisions between the local folder and the bucket."
            : string.Empty;

        PreviewStatusText =
            $"Preview ID: {result.PreviewId}\n"
            + $"Action: {(result.Enable ? "Enable HFDrive in this bucket" : "Connect to the existing HF Drive")}\n"
            + $"HEAD generation: {(result.HeadGeneration is { } generation ? generation.ToString() : "none — this setup creates the workspace at enable")}\n"
            + $"Local scan generation: {result.LocalScanGeneration}\n"
            + $"Ordinary bucket files observed: {result.OrdinaryFileCount}\n"
            + $"Proposed actions: {result.ProposedActionCount} total, {result.ProposedActions.Count} shown\n"
            + $"Collisions: {result.Collisions.Count} shown of the recorded categories below\n"
            + $"Visibility: {result.Visibility}\n"
            + $"Review required: {(result.RequiresReview ? "yes — every collision category must be reviewed before connecting" : "no")}";

        ReviewText =
            $"Owner ID: {result.Binding.OwnerId} · kind: {result.Binding.OwnerKind} · namespace: {result.Binding.OwnerNamespace}\n"
            + $"Bucket ID: {result.Binding.BucketId} · name: {result.Binding.Bucket}\n"
            + $"Bucket web: {BucketWebUrl.For(result.Binding.OwnerNamespace, result.Binding.Bucket)}\n"
            + $"Workspace: {result.Binding.WorkspaceId}\n"
            + $"Visibility: {result.Visibility}\n"
            + $"Action: {(result.Enable ? "Enable HFDrive in this bucket" : "Connect to the existing HF Drive")}\n"
            + $"Ordinary bucket files observed: {result.OrdinaryFileCount}\n"
            + $"Local folder: {RootPathText.Trim()}\n"
            + $"Access mode: {(SelectedMode.Mode == ConnectionMode.ReadOnly ? "Read-only" : "Writable")}\n"
            + $"HEAD generation: {(result.HeadGeneration is { } g ? g.ToString() : "none — this setup creates the workspace at enable")}\n"
            + "Ordinary files stay at their literal bucket keys; HF Drive bookkeeping lives under .hfdrive/.";

        StatusText = "Connect preview produced from the persisted scan.";
    }

    // ── Connect ───────────────────────────────────────────────────────────

    [RelayCommand(CanExecute = nameof(CanConnect))]
    private async Task ConnectAsync(CancellationToken cancellationToken)
    {
        if (!CanConnect()) return;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        Guid previewId = _previewId;
        bool acceptPublicHistory = PublicHistoryConsent;
        bool acceptReview = ReviewConsent;
        IsBusy = true;
        BusyText = _preview is { Enable: true } ? "Enabling HF Drive…" : "Connecting the local folder…";
        ErrorText = null;
        try
        {
            ConnectResult result = await _session
                .SendAsync(Commands.Connect, new ConnectRequest
                {
                    OperationId = Guid.NewGuid(),
                    PreviewId = previewId,
                    AcceptPublicHistory = acceptPublicHistory,
                    AcceptReview = acceptReview,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            if (result.CapabilityEvidence is { } evidence) ApplyCapabilityEvidence(evidence);
            _connected = true;
            ConnectStatusText = "Connected. Provider-returned connection status:\n" + DescribeStatus(result.Status);
            StatusText = string.Empty;
            UpdateStepText();
        }
        catch (ProtocolException ex) when (ex.Error.Code == ProtocolErrorCode.PreviewChanged)
        {
            if (IsScopeStale(scope)) return;
            ErrorText = "The preview inputs changed; the refreshed preview below must be reviewed before connecting.";
            await RefreshPreviewAfterChangeAsync(cancellationToken).ConfigureAwait(true);
            return;
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            if (_connected) await RefreshSharedStatusAsync(cancellationToken).ConfigureAwait(true);
            IsBusy = false;
            BusyText = string.Empty;
            WizardStateChanged();
        }
    }

    private bool CanConnect() => !IsBusy && _previewValid && !_connected
        && (!RequiresReview || ReviewConsent)
        && FinalActionBlockedReason.Length == 0;

    private async Task RefreshPreviewAfterChangeAsync(CancellationToken cancellationToken)
    {
        if (_preview is null || !_setupValid) return;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token, cancellationToken);
        var scope = BeginScope();
        try
        {
            PreviewConnectResult result = await _session
                .SendAsync(Commands.PreviewConnect, new PreviewConnectRequest
                {
                    OperationId = Guid.NewGuid(),
                    ConnectionId = _connectionId,
                    RootPath = RootPathText.Trim(),
                    Mode = SelectedMode.Mode,
                }, request.Token)
                .ConfigureAwait(true);
            if (IsScopeStale(scope)) return;
            if (result.ConnectionId != _connectionId) return;
            ApplyPreview(result);
            StatusText = "The preview was refreshed because its inputs changed. Review it again before connecting.";
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (!IsScopeStale(scope)) ShowError(ex);
        }
        finally
        {
            // Stale consent must never survive a refreshed preview.
            ReviewConsent = false;
            PublicHistoryConsent = false;
            CurrentStep = 3;
            WizardStateChanged();
        }
    }

    private async Task RefreshSharedStatusAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _main.RefreshCommand.ExecuteAsync(null).ConfigureAwait(true);
            ConnectStatusText += "\nShared account/connection status refreshed from the provider.";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            ConnectStatusText += $"\nThe shared status refresh failed: {ErrorMessage(ex)}";
        }
    }

    private static string DescribeStatus(ConnectionStatus status)
    {
        string owner = $"{status.Owner.DisplayName} (ID {status.Owner.OwnerId}, {status.Owner.OwnerKind}, {status.Owner.Namespace ?? "namespace not reported"})";
        return
            $"Connection ID: {status.ConnectionId}\n"
            + $"Workspace: {status.WorkspaceId}\n"
            + $"Owner: {owner}\n"
            + $"Bucket: {status.Bucket.Name} (ID {status.Bucket.BucketId}, {status.Bucket.Visibility})\n"
            + $"Bucket web: {BucketWebUrl.For(status.Bucket)}\n"
            + $"Local folder: {status.RootPath}\n"
            + $"Mode: {(status.Mode == ConnectionMode.ReadOnly ? "Read-only" : "Writable")}\n"
            + $"Capability: {status.Capability}\n"
            + $"State: {StatusDisplayText.Get(status)}\n"
            + $"Last observed commit: {status.ObservedCommit?.ToString() ?? "none"}\n"
            + $"Published commit: {status.PublishedCommit?.ToString() ?? "none"}\n"
            + $"Applied commit: {status.AppliedCommit?.ToString() ?? "none"}\n"
            + $"Files: {status.PendingFiles} pending, {status.DirtyFiles} local changes, {status.ConflictFiles} conflicts, {status.OnlineOnlyFiles} online-only, {status.PinnedFiles} pinned\n"
            + $"Updated: {status.UpdatedAt}"
            + (status.LastError is { } error ? $"\nLast error: {error.Code}: {error.Message}" : string.Empty);
    }

    // ── Session events ─────────────────────────────────────────────────────

    private void OnMainConnectionsChanged(object? sender, NotifyCollectionChangedEventArgs args) =>
        RefreshRepairConnections();

    private void RefreshRepairConnections()
    {
        for (int index = RepairConnections.Count - 1; index >= 0; index--)
        {
            Guid connectionId = RepairConnections[index].Status.ConnectionId;
            bool stillWritable = _main.Connections.Any(candidate =>
                candidate.Status.ConnectionId == connectionId
                && candidate.Status.Mode == ConnectionMode.Writable);
            if (!stillWritable) RepairConnections.RemoveAt(index);
        }
        foreach (ConnectionViewModel connection in _main.Connections)
        {
            if (connection.Status.Mode != ConnectionMode.Writable
                || RepairConnections.Any(candidate => candidate.Status.ConnectionId == connection.Status.ConnectionId))
                continue;
            RepairConnections.Add(connection);
        }
        Guid? selectedId = SelectedRepairConnection?.Status.ConnectionId;
        if (selectedId is null
            || !RepairConnections.Any(connection => connection.Status.ConnectionId == selectedId))
            SelectedRepairConnection = RepairConnections.FirstOrDefault();
        OnPropertyChanged(nameof(IsRepairVisible));
        OnPropertyChanged(nameof(RepairActionEnabled));
    }

    private void OnSessionChanged(object? sender, EventArgs args) =>
        _dispatcher.TryEnqueue(() =>
        {
            if (_disposed) return;
            if (_session.State != ProviderConnectionState.Ready)
                StatusText = "The provider connection is not ready; reconnect before continuing the wizard.";
            WizardStateChanged();
        });

    private void OnMainPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs args)
    {
        if (_disposed) return;
        if (args.PropertyName == nameof(MainViewModel.Account) && _main.HasObservedStatus && _main.Account is { } account)
            ApplyAccount(account);
        WizardStateChanged();
    }

    // ── Helpers ────────────────────────────────────────────────────────────

    private static string ErrorMessage(Exception error) => error is ProtocolException protocol
        ? $"{protocol.Error.Code}: {protocol.Error.Message}"
        : error.Message;

    private void ShowError(Exception error)
    {
        string message = ErrorMessage(error);
        ErrorText = message;
        StatusText = NextBlockedReason(CurrentStep);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _session.StateChanged -= OnSessionChanged;
        _main.PropertyChanged -= OnMainPropertyChanged;
        _main.Connections.CollectionChanged -= OnMainConnectionsChanged;
        _lifetime.Cancel();
        _ownersRequest?.Cancel();
        _bucketsRequest?.Cancel();
        _inspectRequest?.Cancel();
        _lifetime.Dispose();
    }
}
