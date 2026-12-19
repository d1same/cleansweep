using CleanSweep.Core.Execution;
using CleanSweep.Core.Models;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Scanning;
using Microsoft.Win32;
using Xunit;

namespace CleanSweep.Tests;

/// <summary>
/// End-to-end isolated sandbox tests exercising real filesystem folders, real HKCU test registry keys,
/// Dry-Run vs real cleanup, .reg backup generation, sibling-app protection, and zero-footprint cleanup.
/// </summary>
public sealed class LeftoverScannerAndCleanerTests : IDisposable
{
    private readonly string _sandboxRoot;
    private readonly string _testRegPrefix;
    private readonly string _tempSessionRoot;

    public LeftoverScannerAndCleanerTests()
    {
        var id = Guid.NewGuid().ToString("N")[..10];
        _sandboxRoot = Path.Combine(Path.GetTempPath(), $"CleanSweep_Sandbox_{id}");
        _tempSessionRoot = Path.Combine(_sandboxRoot, "SessionTemp");
        _testRegPrefix = $@"SOFTWARE\CleanSweepTestSandbox_{id}";

        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "ProgramFiles"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "ProgramFilesX86"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "ProgramData"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Local"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Roaming"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "UserProfile", "AppData", "LocalLow"));
        Directory.CreateDirectory(Path.Combine(_sandboxRoot, "UserProfile", "Desktop"));
        Directory.CreateDirectory(_tempSessionRoot);
    }

    [Fact]
    public async Task EndToEnd_ScanDryRunAndClean_RemovesOnlyTargetAppLeavesSiblingIntactAndBacksUpRegistry()
    {
        // Arrange: Create two sibling apps from same vendor "NovaCorp"
        // - NovaDraw (uninstalled target)
        // - NovaEdit (STILL installed — MUST remain untouched!)
        var novaDrawInstall = Path.Combine(_sandboxRoot, "ProgramFiles", "NovaCorp", "NovaDraw");
        var novaEditInstall = Path.Combine(_sandboxRoot, "ProgramFiles", "NovaCorp", "NovaEdit");
        var novaDrawLocal = Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Local", "NovaDraw");
        var novaDrawRoaming = Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Roaming", "NovaCorp", "NovaDraw");
        var novaEditRoaming = Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Roaming", "NovaCorp", "NovaEdit");

        Directory.CreateDirectory(novaDrawInstall);
        Directory.CreateDirectory(novaEditInstall);
        Directory.CreateDirectory(novaDrawLocal);
        Directory.CreateDirectory(novaDrawRoaming);
        Directory.CreateDirectory(novaEditRoaming);

        File.WriteAllText(Path.Combine(novaDrawInstall, "novadraw.exe"), "binary-placeholder");
        File.WriteAllText(Path.Combine(novaDrawLocal, "cache.bin"), new string('A', 4096));
        File.WriteAllText(Path.Combine(novaDrawRoaming, "prefs.json"), "{\"theme\":\"dark\"}");
        File.WriteAllText(Path.Combine(novaEditInstall, "novaedit.exe"), "keep-me");
        File.WriteAllText(Path.Combine(novaEditRoaming, "important.json"), "keep-me");

        // Create isolated HKCU registry entries for both apps
        using (var drawKey = Registry.CurrentUser.CreateSubKey($@"{_testRegPrefix}\NovaCorp\NovaDraw"))
        {
            drawKey.SetValue("LicenseHint", "Trial");
            drawKey.SetValue("LaunchCount", 7, RegistryValueKind.DWord);
        }

        using (var editKey = Registry.CurrentUser.CreateSubKey($@"{_testRegPrefix}\NovaCorp\NovaEdit"))
        {
            editKey.SetValue("KeepMe", "Yes");
        }

        var targetApp = new InstalledApp
        {
            Id = "TEST:NovaDraw",
            DisplayName = "NovaDraw 4.2",
            Publisher = "NovaCorp Inc.",
            InstallLocation = novaDrawInstall,
            ExecutablePathHint = Path.Combine(novaDrawInstall, "novadraw.exe"),
            Source = AppSource.Win32User64
        };

        var siblingApp = new InstalledApp
        {
            Id = "TEST:NovaEdit",
            DisplayName = "NovaEdit 4.2",
            Publisher = "NovaCorp Inc.",
            InstallLocation = novaEditInstall,
            ExecutablePathHint = Path.Combine(novaEditInstall, "novaedit.exe"),
            Source = AppSource.Win32User64
        };

        var safetyEnv = new SafetyEnvironment
        {
            WindowsDir = @"C:\Windows",
            ProgramFiles = Path.Combine(_sandboxRoot, "ProgramFiles"),
            ProgramFilesX86 = Path.Combine(_sandboxRoot, "ProgramFilesX86"),
            ProgramData = Path.Combine(_sandboxRoot, "ProgramData"),
            UserProfile = Path.Combine(_sandboxRoot, "UserProfile"),
            LocalAppData = Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Local"),
            RoamingAppData = Path.Combine(_sandboxRoot, "UserProfile", "AppData", "Roaming"),
            TempDir = _tempSessionRoot,
            AppBaseDir = @"C:\Tools\CleanSweep"
        };

        var scanLocations = new LeftoverScanLocations
        {
            LocalAppData = safetyEnv.LocalAppData,
            RoamingAppData = safetyEnv.RoamingAppData,
            ProgramData = safetyEnv.ProgramData,
            UserProfile = safetyEnv.UserProfile,
            UserDesktop = Path.Combine(_sandboxRoot, "UserProfile", "Desktop"),
            CommonDesktop = string.Empty,
            UserStartMenu = string.Empty,
            CommonStartMenu = string.Empty,
            ScanRegistry = true,
            RegistrySoftwarePrefix = _testRegPrefix
        };

        var guard = new SafetyGuard(safetyEnv);
        var scanner = new LeftoverScanner(guard, scanLocations);
        var selfCleanup = new SelfCleanupService(_tempSessionRoot);
        var cleaner = new LeftoverCleaner(guard, selfCleanup);

        // Act 1: Scan leftovers with NovaEdit still installed
        var report = scanner.Scan(targetApp, remainingInstalledApps: [siblingApp]);

        // Assert 1: Finds NovaDraw's Safe + Review items, NEVER touches NovaEdit
        Assert.Contains(report.Items, i => i.TargetPath.Equals(novaDrawInstall, StringComparison.OrdinalIgnoreCase) && i.Confidence == LeftoverConfidence.Safe);
        Assert.Contains(report.Items, i => i.TargetPath.Equals(novaDrawLocal, StringComparison.OrdinalIgnoreCase) && i.Confidence == LeftoverConfidence.Safe);
        Assert.Contains(report.Items, i => i.TargetPath.Equals(novaDrawRoaming, StringComparison.OrdinalIgnoreCase) && i.Confidence == LeftoverConfidence.Review);
        Assert.Contains(report.Items, i => i.RegistrySubKeyPath.EndsWith(@"NovaCorp\NovaDraw", StringComparison.OrdinalIgnoreCase) && i.Confidence == LeftoverConfidence.Review);
        Assert.DoesNotContain(report.Items, i => i.TargetPath.Contains("NovaEdit", StringComparison.OrdinalIgnoreCase));

        var appLookup = new Dictionary<string, InstalledApp> { [targetApp.Id] = targetApp };

        // Act 2: Dry-Run cleanup MUST NOT delete anything
        var drySummary = await cleaner.CleanAsync(
            report.Items,
            appLookup,
            remainingInstalledApps: [siblingApp],
            new CleanupOptions { DryRun = true, UseRecycleBin = false, BackupRegistryBeforeDelete = true });

        Assert.True(drySummary.WasDryRun);
        Assert.Equal(report.Items.Count, drySummary.SucceededCount);
        Assert.True(Directory.Exists(novaDrawInstall));
        Assert.True(Directory.Exists(novaDrawLocal));
        Assert.NotNull(Registry.CurrentUser.OpenSubKey($@"{_testRegPrefix}\NovaCorp\NovaDraw"));
        Assert.False(selfCleanup.HasSessionArtifacts);

        // Act 3: Real cleanup (permanent delete inside isolated temp sandbox + .reg backup)
        var realSummary = await cleaner.CleanAsync(
            report.Items,
            appLookup,
            remainingInstalledApps: [siblingApp],
            new CleanupOptions { DryRun = false, UseRecycleBin = false, BackupRegistryBeforeDelete = true });

        Assert.False(realSummary.WasDryRun);
        Assert.Equal(0, realSummary.FailedCount);
        Assert.True(realSummary.BytesReclaimed >= 4096);

        // Target app leftovers are GONE
        Assert.False(Directory.Exists(novaDrawInstall));
        Assert.False(Directory.Exists(novaDrawLocal));
        Assert.False(Directory.Exists(novaDrawRoaming));
        Assert.Null(Registry.CurrentUser.OpenSubKey($@"{_testRegPrefix}\NovaCorp\NovaDraw"));

        // Sibling still-installed app is 100% INTACT!
        Assert.True(Directory.Exists(novaEditInstall));
        Assert.True(File.Exists(Path.Combine(novaEditInstall, "novaedit.exe")));
        Assert.True(Directory.Exists(novaEditRoaming));
        using (var survivingKey = Registry.CurrentUser.OpenSubKey($@"{_testRegPrefix}\NovaCorp\NovaEdit"))
        {
            Assert.NotNull(survivingKey);
            Assert.Equal("Yes", survivingKey.GetValue("KeepMe")?.ToString());
        }

        // Valid UTF-16 .reg backup was created in isolated session dir
        Assert.NotNull(realSummary.RegistryBackupFilePath);
        Assert.True(File.Exists(realSummary.RegistryBackupFilePath));
        var regContent = File.ReadAllText(realSummary.RegistryBackupFilePath);
        Assert.Contains("Windows Registry Editor Version 5.00", regContent);
        Assert.Contains("NovaDraw", regContent);
        Assert.Contains("\"LicenseHint\"=\"Trial\"", regContent);
        Assert.Contains("\"LaunchCount\"=dword:00000007", regContent);

        // Act 4: Zero-footprint exit cleans the session temp directory completely!
        var cleanedSessions = selfCleanup.CleanupAllSessionArtifacts(TimeSpan.Zero);
        Assert.True(cleanedSessions >= 1);
        Assert.False(selfCleanup.HasSessionArtifacts);
        Assert.False(File.Exists(realSummary.RegistryBackupFilePath));
    }

    public void Dispose()
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(_testRegPrefix, throwOnMissingSubKey: false);
        }
        catch
        {
            // Ignore cleanup errors.
        }

        try
        {
            if (Directory.Exists(_sandboxRoot))
            {
                Directory.Delete(_sandboxRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup errors.
        }
    }
}
