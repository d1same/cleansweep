using System.Windows;
using CleanSweep.App.Views;
using CleanSweep.Core.Execution;
using CleanSweep.Core.Native;

namespace CleanSweep.App;

public partial class App : Application
{
    private readonly SelfCleanupService _selfCleanup = new();
    private bool _selfDeleteScheduled;

    protected override void OnStartup(StartupEventArgs e)
    {
        // Restrict Win32 DLL loading to System32 (defeats Downloads-folder DLL hijacking when elevated)
        SystemBinaryResolver.HardenProcessDllSearchOrder();

        base.OnStartup(e);

        // Clean any orphaned temp session directories left from crashed earlier runs
        _selfCleanup.CleanupAllSessionArtifacts(TimeSpan.FromHours(1));

        var dryRunFromCli = e.Args.Any(a =>
            a.Equals("--dry-run", StringComparison.OrdinalIgnoreCase)
            || a.Equals("-dryrun", StringComparison.OrdinalIgnoreCase));

        var mainWindow = new MainWindow(_selfCleanup, dryRunFromCli, MarkSelfDeleteScheduled);
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    private void MarkSelfDeleteScheduled() => _selfDeleteScheduled = true;

    public void ApplyTheme(bool isDark)
    {
        var themeUri = new Uri(
            isDark ? "Themes/ThemePalette.Dark.xaml" : "Themes/ThemePalette.Light.xaml",
            UriKind.Relative);

        var merged = Resources.MergedDictionaries;
        if (merged.Count > 0)
        {
            merged[0] = new ResourceDictionary { Source = themeUri };
        }
        else
        {
            merged.Insert(0, new ResourceDictionary { Source = themeUri });
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        // Zero-footprint guarantee: always wipe all transient session files on exit
        if (!_selfDeleteScheduled)
        {
            _selfCleanup.CleanupAllSessionArtifacts(TimeSpan.FromHours(1));
        }

        base.OnExit(e);
    }
}
