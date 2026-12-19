using CleanSweep.Core.Execution;
using CleanSweep.Core.Models;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Scanning;
using Xunit;

namespace CleanSweep.Tests;

public sealed class BatchUninstallAndSelfCleanupTests : IDisposable
{
    private readonly string _tempRoot;

    public BatchUninstallAndSelfCleanupTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"CleanSweep_BatchTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public async Task BatchUninstall_FallsBackToInteractiveAndProtectsFailedAppsFromLeftoverScan()
    {
        var appAInstall = Path.Combine(_tempRoot, "Apps", "AppAlpha");
        var appBInstall = Path.Combine(_tempRoot, "Apps", "AppBeta");
        Directory.CreateDirectory(appAInstall);
        Directory.CreateDirectory(appBInstall);
        File.WriteAllText(Path.Combine(appAInstall, "a.bin"), "alpha");
        File.WriteAllText(Path.Combine(appBInstall, "b.bin"), "beta");

        var appA = new InstalledApp
        {
            Id = "A",
            DisplayName = "AppAlpha",
            Publisher = "TestPub",
            InstallLocation = appAInstall,
            UninstallString = @"C:\Fake\unins000.exe",
            InstallerType = InstallerType.InnoSetup
        };

        var appB = new InstalledApp
        {
            Id = "B",
            DisplayName = "AppBeta",
            Publisher = "TestPub",
            InstallLocation = appBInstall,
            UninstallString = @"C:\Fake\beta_uninstall.exe",
            InstallerType = InstallerType.Nsis
        };

        var runner = new FakeProcessRunner(cmd =>
        {
            // AppAlpha fails quiet mode, succeeds interactive fallback!
            if (cmd.FileName.Contains("unins000", StringComparison.OrdinalIgnoreCase))
            {
                return cmd.IsQuiet
                    ? new ProcessExecutionResult(true, 1, false, "Quiet rejected")
                    : new ProcessExecutionResult(true, 0, false, "Interactive succeeded");
            }

            // AppBeta fails both
            return new ProcessExecutionResult(true, 1603, false, "Fatal error");
        });

        var restoreCalls = 0;
        var scanLocations = new LeftoverScanLocations
        {
            LocalAppData = Path.Combine(_tempRoot, "Local"),
            RoamingAppData = Path.Combine(_tempRoot, "Roaming"),
            ProgramData = Path.Combine(_tempRoot, "ProgramData"),
            UserProfile = _tempRoot,
            UserDesktop = string.Empty,
            CommonDesktop = string.Empty,
            UserStartMenu = string.Empty,
            CommonStartMenu = string.Empty,
            ScanRegistry = false
        };

        var engine = new BatchUninstallEngine(
            new LeftoverScanner(new SafetyGuard(), scanLocations),
            runner,
            _ => { restoreCalls++; return (true, "Created"); });

        var result = await engine.ExecuteBatchAsync(
            selectedApps: [appA, appB],
            fullInstalledCatalog: [appA, appB],
            new BatchUninstallOptions
            {
                PreferQuietUninstall = true,
                FallbackToInteractiveIfQuietFails = true,
                CreateRestorePoint = true,
                ForceRemoveIfUninstallerFails = false,
                DryRun = false
            });

        Assert.Equal(1, restoreCalls);
        Assert.True(result.RestorePointCreated);
        Assert.Equal(BatchItemStatus.Completed, result.AppResults[0].Status);
        Assert.Equal(BatchItemStatus.Failed, result.AppResults[1].Status);

        // Leftovers MUST include AppAlpha's remaining dir, and MUST NOT touch failed AppBeta's dir!
        Assert.Contains(result.Leftovers, l => l.AppId == "A" && l.TargetPath.Equals(appAInstall, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(result.Leftovers, l => l.AppId == "B");
    }

    [Fact]
    public async Task BatchUninstall_DryRun_NeverLaunchesProcessOrRestorePoint()
    {
        var runner = new FakeProcessRunner(_ => throw new InvalidOperationException("Should not run in Dry-Run!"));
        var restoreCalled = false;

        var app = new InstalledApp
        {
            Id = "DryApp",
            DisplayName = "DryApp",
            UninstallString = @"C:\Fake\uninstall.exe"
        };

        var engine = new BatchUninstallEngine(
            new LeftoverScanner(new SafetyGuard(), new LeftoverScanLocations { ScanRegistry = false }),
            runner,
            _ => { restoreCalled = true; return (true, "nope"); });

        var result = await engine.ExecuteBatchAsync(
            [app],
            [app],
            new BatchUninstallOptions { DryRun = true, CreateRestorePoint = true });

        Assert.True(result.WasDryRun);
        Assert.False(restoreCalled);
        Assert.Equal(BatchItemStatus.Completed, result.AppResults[0].Status);
    }

    [Fact]
    public void SelfCleanupService_WipesSessionAndStaleDirsAndGuardsSelfDelete()
    {
        var tempArea = Path.Combine(_tempRoot, "SelfCleanupTemp");
        Directory.CreateDirectory(tempArea);

        // Create a stale leftover session dir from a "prior crash"
        var staleDir = Path.Combine(tempArea, $"{SelfCleanupService.SessionFolderPrefix}stale001");
        Directory.CreateDirectory(staleDir);
        File.WriteAllText(Path.Combine(staleDir, "old.reg"), "old");
        Directory.SetLastWriteTimeUtc(staleDir, DateTime.UtcNow.AddHours(-3));

        var service = new SelfCleanupService(tempArea);
        Assert.False(service.HasSessionArtifacts);

        var sessionDir = service.EnsureSessionDirectory();
        var backupFile = Path.Combine(sessionDir, "backup.reg");
        File.WriteAllText(backupFile, "Windows Registry Editor Version 5.00");
        service.RegisterSessionFile(backupFile);

        var exportPath = Path.Combine(_tempRoot, "UserExport", "saved.reg");
        Assert.True(service.ExportSessionFile(backupFile, exportPath));
        Assert.True(File.Exists(exportPath));

        var cleaned = service.CleanupAllSessionArtifacts(TimeSpan.FromHours(1));
        Assert.Equal(2, cleaned);
        Assert.False(Directory.Exists(sessionDir));
        Assert.False(Directory.Exists(staleDir));
        Assert.True(File.Exists(exportPath)); // User's explicit export stays intact!

        // Guard checks for SelfDelete
        var fakeBuildExe = Path.Combine(_tempRoot, "bin", "Debug", "net10.0-windows", "CleanSweep.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(fakeBuildExe)!);
        File.WriteAllText(fakeBuildExe, "stub");
        Assert.False(SelfCleanupService.CanScheduleSelfDelete(fakeBuildExe).CanSelfDelete);

        var fakePortableExe = Path.Combine(_tempRoot, "Portable", "CleanSweep.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(fakePortableExe)!);
        File.WriteAllText(fakePortableExe, "stub");
        Assert.True(SelfCleanupService.CanScheduleSelfDelete(fakePortableExe).CanSelfDelete);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }

    private sealed class FakeProcessRunner(Func<ParsedCommand, ProcessExecutionResult> handler) : IUninstallProcessRunner
    {
        public Task<ProcessExecutionResult> RunAsync(ParsedCommand command, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult(handler(command));
    }
}
