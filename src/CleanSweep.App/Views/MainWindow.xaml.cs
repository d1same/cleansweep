using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using CleanSweep.App.Services;
using CleanSweep.App.ViewModels;
using CleanSweep.Core.Execution;
using Microsoft.Win32;

namespace CleanSweep.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private readonly Action _onSelfDeleteScheduled;
    private int _lastClickedIndex = -1;

    public MainWindow(SelfCleanupService selfCleanup, bool startInDryRun, Action onSelfDeleteScheduled)
    {
        InitializeComponent();
        _onSelfDeleteScheduled = onSelfDeleteScheduled;

        _viewModel = new MainViewModel(selfCleanup, Dispatcher)
        {
            IsDryRunMode = startInDryRun
        };

        _viewModel.ThemeChanged += isDark =>
        {
            if (Application.Current is App app)
            {
                app.ApplyTheme(isDark);
            }

            WindowBackdropHelper.ApplyChrome(this, isDark);
        };

        _viewModel.ConfirmActionRequested += (title, body) =>
            MessageBox.Show(this, body, title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;

        _viewModel.ElevationPromptRequested += () =>
            MessageBox.Show(
                this,
                "One or more selected apps are installed machine-wide (HKLM) and may require Administrator permissions to uninstall cleanly.\n\nRelaunch CleanSweep as Administrator now?",
                "Administrator Privileges Recommended",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information) == MessageBoxResult.Yes;

        DataContext = _viewModel;

        SourceInitialized += (_, _) => WindowBackdropHelper.ApplyChrome(this, _viewModel.IsDarkTheme);
        Loaded += async (_, _) => await _viewModel.LoadAppsAsync();
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            SearchBox.Focus();
            SearchBox.SelectAll();
            e.Handled = true;
            return;
        }

        if (e.Key == Key.F5 && _viewModel.IsAppListVisible)
        {
            if (_viewModel.RefreshCommand.CanExecute(null))
            {
                _viewModel.RefreshCommand.Execute(null);
            }

            e.Handled = true;
            return;
        }

        if (e.Key == Key.A
            && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control
            && _viewModel.IsAppListVisible
            && !SearchBox.IsKeyboardFocused)
        {
            _viewModel.SelectAllVisibleCommand.Execute(null);
            e.Handled = true;
            return;
        }

        if (e.Key == Key.Escape && _viewModel.IsAppListVisible)
        {
            if (!string.IsNullOrWhiteSpace(_viewModel.SearchQuery))
            {
                _viewModel.SearchQuery = string.Empty;
            }
            else if (_viewModel.SelectedAppCount > 0)
            {
                _viewModel.ClearSelectionCommand.Execute(null);
            }

            e.Handled = true;
        }
    }

    private void AppsListView_PreviewMouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        var row = FindAncestor<ListViewItem>(e.OriginalSource as DependencyObject);
        if (row?.DataContext is not AppItemViewModel vm)
        {
            return;
        }

        var idx = _viewModel.FilteredApps.IndexOf(vm);
        if (idx < 0)
        {
            return;
        }

        var clickedCheckBox = FindAncestor<CheckBox>(e.OriginalSource as DependencyObject) is not null;
        if ((Keyboard.Modifiers & ModifierKeys.Shift) == ModifierKeys.Shift && _lastClickedIndex >= 0)
        {
            _viewModel.SelectRange(_lastClickedIndex, idx, true);
            if (clickedCheckBox)
            {
                e.Handled = true;
            }

            return;
        }

        if (!clickedCheckBox)
        {
            vm.IsSelected = !vm.IsSelected;
        }

        _lastClickedIndex = idx;
    }

    private void AppsListView_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Space && AppsListView.SelectedItem is AppItemViewModel vm)
        {
            vm.IsSelected = !vm.IsSelected;
            e.Handled = true;
        }
    }

    private void ClearSearchButton_Click(object sender, RoutedEventArgs e)
    {
        _viewModel.SearchQuery = string.Empty;
        SearchBox.Focus();
    }

    private void ThemeToggleButton_Click(object sender, RoutedEventArgs e)
    {
        _viewModel.IsDarkTheme = !_viewModel.IsDarkTheme;
    }

    private void ElevationButton_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel.IsElevated)
        {
            return;
        }

        if (ElevationService.TryRelaunchElevated())
        {
            Application.Current.Shutdown();
        }
    }

    private void CleanAndExitButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new ExitCleanupDialog(
            _viewModel.SelfCleanup,
            _viewModel.LastCleanupSummary?.RegistryBackupFilePath,
            _viewModel.IsDarkTheme)
        {
            Owner = this
        };

        if (dialog.ShowDialog() == true && dialog.ShouldExit)
        {
            if (dialog.SelfDeleteRequested)
            {
                var (scheduled, msg) = _viewModel.SelfCleanup.ScheduleSelfDeleteOnExit();
                if (!scheduled)
                {
                    MessageBox.Show(this, msg, "Self-Delete Unavailable", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                _onSelfDeleteScheduled();
            }
            else
            {
                _viewModel.SelfCleanup.CleanupAllSessionArtifacts(TimeSpan.FromHours(1));
            }

            Application.Current.Shutdown();
        }
    }

    private void ExportLatestBackup_Click(object sender, RoutedEventArgs e)
    {
        var backupPath = _viewModel.LastCleanupSummary?.RegistryBackupFilePath;
        if (string.IsNullOrWhiteSpace(backupPath) || !File.Exists(backupPath))
        {
            return;
        }

        var dlg = new SaveFileDialog
        {
            Title = "Save Registry Backup (.reg)",
            Filter = "Registry Files (*.reg)|*.reg",
            FileName = Path.GetFileName(backupPath),
            DefaultExt = ".reg"
        };

        if (dlg.ShowDialog(this) == true && _viewModel.SelfCleanup.ExportSessionFile(backupPath, dlg.FileName))
        {
            MessageBox.Show(this, $"Registry backup saved to:\n{dlg.FileName}", "Backup Saved", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void ContextOpenFolder_Click(object sender, RoutedEventArgs e)
    {
        if (GetAppFromMenuItem(sender) is { } app)
        {
            var path = !string.IsNullOrWhiteSpace(app.Model.InstallLocation)
                ? app.Model.InstallLocation
                : app.Model.ExecutablePathHint;
            MainViewModel.OpenInExplorer(path);
        }
    }

    private void ContextCopyRegPath_Click(object sender, RoutedEventArgs e)
    {
        if (GetAppFromMenuItem(sender) is { } app && !string.IsNullOrWhiteSpace(app.Model.FullRegistryPath))
        {
            Clipboard.SetText(app.Model.FullRegistryPath);
        }
    }

    private void ContextCopyUninstallCmd_Click(object sender, RoutedEventArgs e)
    {
        if (GetAppFromMenuItem(sender) is { } app && !string.IsNullOrWhiteSpace(app.Model.UninstallString))
        {
            Clipboard.SetText(app.Model.UninstallString);
        }
    }

    private void ContextDeepScanSingle_Click(object sender, RoutedEventArgs e)
    {
        if (GetAppFromMenuItem(sender) is { } app)
        {
            _viewModel.ClearSelectionCommand.Execute(null);
            app.IsSelected = true;
            if (_viewModel.DeepScanSelectedCommand.CanExecute(null))
            {
                _viewModel.DeepScanSelectedCommand.Execute(null);
            }
        }
    }

    private void LeftoverCopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (GetLeftoverFromMenuItem(sender) is { } item)
        {
            Clipboard.SetText(item.TargetPath);
        }
    }

    private void LeftoverOpenExplorer_Click(object sender, RoutedEventArgs e)
    {
        if (GetLeftoverFromMenuItem(sender) is { } item && !item.IsRegistryItem)
        {
            MainViewModel.OpenInExplorer(item.TargetPath);
        }
    }

    private static AppItemViewModel? GetAppFromMenuItem(object sender) =>
        sender is MenuItem mi && mi.Parent is ContextMenu cm && cm.PlacementTarget is FrameworkElement fe
            ? fe.DataContext as AppItemViewModel
            : null;

    private static LeftoverItemViewModel? GetLeftoverFromMenuItem(object sender) =>
        sender is MenuItem mi && mi.Parent is ContextMenu cm && cm.PlacementTarget is FrameworkElement fe
            ? fe.DataContext as LeftoverItemViewModel
            : null;

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match)
            {
                return match;
            }

            current = VisualTreeHelper.GetParent(current);
        }

        return null;
    }
}
