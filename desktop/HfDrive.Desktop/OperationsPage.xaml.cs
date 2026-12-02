using HfDrive.Desktop.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Foundation;

namespace HfDrive.Desktop;

/// <summary>
/// Advanced activity and recovery surface: connection controls, conflicts,
/// history/restore and diagnostics. Every command targets the shared provider
/// session; the page itself owns no state beyond the view model handed to it
/// at navigation. Provider-wide settings are owned by SettingsPage.
/// </summary>
public sealed partial class OperationsPage : Page
{
    public OperationsPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
    }

    public OperationsViewModel ViewModel { get; private set; } = null!;

    /// <summary>True while a Remove connection landing waits for the first live layout.</summary>
    private bool _removeConnectionLandingPending;

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is OperationsViewModel viewModel)
        {
            ViewModel = viewModel;
            Bindings.Update();
        }
    }

    /// <summary>
    /// Lands on the Remove connection card: scrolls so its heading, removal
    /// mode and preview controls are in view and moves keyboard focus to the
    /// removal mode. Presentation only — nothing is prepared, confirmed or
    /// otherwise submitted; every removal step stays with the user. Defers
    /// until the page has a live layout.
    /// </summary>
    internal void FocusRemoveConnectionWorkflow()
    {
        if (!IsLoaded)
        {
            _removeConnectionLandingPending = true;
            return;
        }
        BringRemoveConnectionIntoView();
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (!_removeConnectionLandingPending) return;
        _removeConnectionLandingPending = false;
        BringRemoveConnectionIntoView();
    }

    /// <summary>
    /// Scrolls the Remove connection card's top to the top of the viewport and
    /// focuses the removal mode, after the current layout pass gives the card
    /// real bounds. Focus is programmatic only: it never opens the picker and
    /// never runs any command.
    /// </summary>
    private void BringRemoveConnectionIntoView()
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            Point origin = RemoveConnectionCard.TransformToVisual(PageScroller)
                .TransformPoint(new Point(0, 0));
            PageScroller.ChangeView(null, Math.Max(0, origin.Y - 12), null, disableAnimation: true);
            RemovalModePicker.Focus(FocusState.Programmatic);
        });
    }
}
