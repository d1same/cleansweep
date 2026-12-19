using System.IO;
using System.Windows;
using CleanSweep.App.Services;
using CleanSweep.Core.Execution;
using Microsoft.Win32;

namespace CleanSweep.App.Views;

public partial class ExitCleanupDialog : Window
{
    private readonly SelfCleanupService _selfCleanup;
    private readonly string? _latestRegBackupPath;

    public bool ShouldExit { get; private set; }
    public bool SelfDeleteRequested { get; private set; }

    public ExitCleanupDialog(SelfCleanupService selfCleanup, string? latestRegBackupPath, bool isDarkTheme)
    {
        InitializeComponent();
        _selfCleanup = selfCleanup;
        _latestRegBackupPath = latestRegBackupPath;

        SourceInitialized += (_, _) => WindowBackdropHelper.ApplyChrome(this, isDarkTheme);

        var fileCount = _selfCleanup.SessionFiles.Count;
        var hasDir = _selfCleanup.HasSessionArtifacts;
        FootprintSummaryText.Text = hasDir
            ? $"• Registry keys created by CleanSweep: 0\n• AppData files created by CleanSweep: 0\n• Temporary session files to wipe now: {fileCount}"
            : "• Registry keys created by CleanSweep: 0\n• AppData files created by CleanSweep: 0\n• Temporary session files on disk: 0 (completely clean)";

        if (!string.IsNullOrWhiteSpace(_latestRegBackupPath) && File.Exists(_latestRegBackupPath))
        {
            ExportBackupButton.Visibility = Visibility.Visible;
        }

        var (canSelfDelete, reason) = SelfCleanupService.CanScheduleSelfDelete(Environment.ProcessPath);
        SelfDeleteCheckBox.IsEnabled = canSelfDelete;
        SelfDeleteNoteText.Text = canSelfDelete
            ? "Removes only this single CleanSweep.exe file after closing (never touches surrounding files or folders)."
            : reason;
    }

    private void ExportBackupButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_latestRegBackupPath) || !File.Exists(_latestRegBackupPath))
        {
            return;
        }

        var dlg = new SaveFileDialog
        {
            Title = "Export Registry Rollback Backup",
            Filter = "Registry Files (*.reg)|*.reg",
            FileName = Path.GetFileName(_latestRegBackupPath),
            DefaultExt = ".reg"
        };

        if (dlg.ShowDialog(this) == true)
        {
            if (_selfCleanup.ExportSessionFile(_latestRegBackupPath, dlg.FileName))
            {
                ExportBackupButton.Content = "Backup Exported ✓";
                ExportBackupButton.IsEnabled = false;
            }
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        ShouldExit = false;
        DialogResult = false;
        Close();
    }

    private void ConfirmExitButton_Click(object sender, RoutedEventArgs e)
    {
        ShouldExit = true;
        SelfDeleteRequested = SelfDeleteCheckBox.IsChecked == true;
        DialogResult = true;
        Close();
    }
}
