using CleanSweep.Core.Models;

namespace CleanSweep.Core.Discovery;

public sealed class AppCatalogService
{
    private readonly Win32AppScanner _win32Scanner;
    private readonly AppxAppScanner _appxScanner;

    public AppCatalogService(Win32AppScanner? win32Scanner = null, AppxAppScanner? appxScanner = null)
    {
        _win32Scanner = win32Scanner ?? new Win32AppScanner();
        _appxScanner = appxScanner ?? new AppxAppScanner();
    }

    public async Task<IReadOnlyList<InstalledApp>> LoadInstalledAppsAsync(
        bool includeMicrosoftStore = true,
        CancellationToken cancellationToken = default)
    {
        var win32Task = Task.Run(() => _win32Scanner.Scan(cancellationToken), cancellationToken);
        var appxTask = includeMicrosoftStore
            ? _appxScanner.ScanAsync(cancellationToken)
            : Task.FromResult<IReadOnlyList<InstalledApp>>([]);

        await Task.WhenAll(win32Task, appxTask).ConfigureAwait(false);

        var combined = new List<InstalledApp>(win32Task.Result.Count + appxTask.Result.Count);
        combined.AddRange(win32Task.Result);
        combined.AddRange(appxTask.Result);

        combined.Sort((a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
        return combined;
    }
}
