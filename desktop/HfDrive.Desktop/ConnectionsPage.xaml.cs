using System.Diagnostics;
using System.IO;
using HfDrive.Desktop.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using Windows.Storage.Pickers;
namespace HfDrive.Desktop;

/// <summary>
/// Connections slice: renders observed per-connection provider status only.
/// </summary>
public sealed partial class ConnectionsPage : Page
{
    public ConnectionsPage()
    {
        InitializeComponent();
    }

    public MainViewModel ViewModel { get; private set; } = null!;

    private void OnRemoveConnectionClick(object sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ConnectionViewModel connection })
        {
            // Land directly on the Remove connection card for this connection;
            // nothing is prepared or removed until the user acts there.
            ((App)Application.Current).OpenConnectionRemoval(connection.Status.ConnectionId);
        }
    }
    private async void OnCleanupRootClick(object sender, RoutedEventArgs e)
    {
        Window? owner = ((App)Application.Current).DesktopWindow;
        if (owner is null)
            return;

        try
        {
            var picker = new FolderPicker
            {
                SuggestedStartLocation = PickerLocationId.ComputerFolder,
                CommitButtonText = "Select folder",
            };
            picker.FileTypeFilter.Add("*");
            WinRT.Interop.InitializeWithWindow.Initialize(
                picker, WinRT.Interop.WindowNative.GetWindowHandle(owner));

            var folder = await picker.PickSingleFolderAsync();
            if (folder is null)
                return;

            CleanupRootResult.Text = "Removing stale registration…";
            var cli = Path.Combine(AppContext.BaseDirectory, "cli", "hfdrive.exe");
            var start = new ProcessStartInfo
            {
                FileName = cli,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            start.ArgumentList.Add("cleanup-root");
            start.ArgumentList.Add("--path");
            start.ArgumentList.Add(folder.Path);

            using var process = Process.Start(start)
                ?? throw new InvalidOperationException("The HF Drive CLI did not start.");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();
            CleanupRootResult.Text = process.ExitCode == 0
                ? (await stdout).Trim()
                : $"Cleanup failed: {(await stderr).Trim()}";
        }
        catch (Exception ex)
        {
            CleanupRootResult.Text = $"Cleanup failed: {ex.Message}";
        }
    }


    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is MainViewModel viewModel)
        {
            ViewModel = viewModel;
            Bindings.Update();
        }
    }
}
