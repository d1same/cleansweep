using System.Diagnostics;
using CleanSweep.Core.Execution;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;
using CleanSweep.Core.Safety;
using Xunit;

namespace CleanSweep.Tests;

/// <summary>
/// Regression tests verifying fixes for every boundary violation identified during
/// the Cloudflare security-audit-skill review.
/// </summary>
public sealed class SecurityAuditRegressionTests : IDisposable
{
    private readonly string _tempRoot;

    public SecurityAuditRegressionTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"CleanSweep_SecTest_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    private static readonly InstalledApp SampleApp = new()
    {
        Id = "SEC:App",
        DisplayName = "SampleApp",
        Publisher = "SamplePub",
        InstallLocation = @"C:\Program Files\SamplePub\SampleApp"
    };

    [Theory]
    [InlineData(@"C:\Program Files\SamplePub\SampleApp:evilstream")]
    [InlineData(@"C:\Program Files\SamplePub\NUL")]
    [InlineData(@"C:\Program Files\SamplePub\CON.txt")]
    [InlineData(@"C:\Program Files\SamplePub\COM1")]
    [InlineData(@"C:\Program Files\SamplePub\SampleApp.")]
    [InlineData(@"C:\Program Files\SamplePub\SampleApp ")]
    public void SafetyGuard_BlocksNtfsAdsReservedDevicesAndTrailingDots(string maliciousPath)
    {
        var guard = new SafetyGuard();
        var decision = guard.EvaluateFilesystemPath(maliciousPath, SampleApp, []);
        Assert.False(decision.IsAllowed, $"Expected '{maliciousPath}' to be blocked.");
    }

    [Fact]
    public void SafetyGuard_BlocksNullBytesAndControlChars()
    {
        var guard = new SafetyGuard();
        Assert.False(guard.EvaluateFilesystemPath("C:\\Program Files\\Acme\\App\0evil", SampleApp, []).IsAllowed);
        Assert.False(guard.EvaluateFilesystemPath("C:\\Program Files\\Acme\\App\nLine2", SampleApp, []).IsAllowed);
    }

    [Fact]
    public void SafetyGuard_BlocksIntermediateAncestorJunctionAttack()
    {
        // Attacker replaces intermediate folder with a junction pointing to a protected directory
        var protectedDir = Path.Combine(_tempRoot, "ProtectedReal");
        var protectedChild = Path.Combine(protectedDir, "SensitiveChild");
        Directory.CreateDirectory(protectedChild);
        File.WriteAllText(Path.Combine(protectedChild, "secret.txt"), "do-not-delete");

        var fakeVendorJunction = Path.Combine(_tempRoot, "FakeVendor");
        CreateJunction(fakeVendorJunction, protectedDir);

        var attackPath = Path.Combine(fakeVendorJunction, "SensitiveChild");
        Assert.True(Directory.Exists(attackPath));

        var guard = new SafetyGuard();
        var decision = guard.EvaluateFilesystemPath(attackPath, SampleApp, []);

        Assert.False(decision.IsAllowed);
        Assert.Contains("reparse", decision.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("App'; Start-Process calc; #")]
    [InlineData("App\" & calc.exe")]
    [InlineData("App$(whoami)")]
    [InlineData("App | rm -rf")]
    [InlineData("App`nEvil")]
    public void UninstallCommandParser_RejectsAppxCommandInjectionPayloads(string maliciousPackageName)
    {
        var app = new InstalledApp
        {
            Id = "APPX:Evil",
            DisplayName = "EvilAppx",
            InstallerType = InstallerType.Appx,
            PackageFullName = maliciousPackageName
        };

        var cmd = UninstallCommandParser.BuildCommand(app, preferQuiet: true);
        Assert.Null(cmd);
    }

    [Fact]
    public void UninstallCommandParser_PinsSystemBinariesToSystem32AgainstBinaryPlanting()
    {
        var msiApp = new InstalledApp
        {
            Id = "MSI:1",
            DisplayName = "MsiTest",
            InstallerType = InstallerType.Msi,
            UninstallString = "msiexec.exe /I{11111111-2222-3333-4444-555555555555}"
        };

        var msiCmd = UninstallCommandParser.BuildCommand(msiApp, preferQuiet: true);
        Assert.NotNull(msiCmd);
        Assert.Equal(SystemBinaryResolver.MsiExecExe, msiCmd.FileName, ignoreCase: true);

        var appxApp = new InstalledApp
        {
            Id = "APPX:Valid",
            DisplayName = "ValidAppx",
            InstallerType = InstallerType.Appx,
            PackageFullName = "Contoso.MyApp_1.2.3.0_x64__8wekyb3d8bbwe"
        };

        var appxCmd = UninstallCommandParser.BuildCommand(appxApp, preferQuiet: true);
        Assert.NotNull(appxCmd);
        Assert.Equal(SystemBinaryResolver.PowerShellExe, appxCmd.FileName, ignoreCase: true);
        Assert.NotNull(appxCmd.ArgumentList);
        Assert.Contains("-NoProfile", appxCmd.ArgumentList);
    }

    [Fact]
    public void SelfCleanupService_DoesNotTraversePlantedTempJunction()
    {
        var tempArea = Path.Combine(_tempRoot, "TempArea");
        var victimDir = Path.Combine(_tempRoot, "VictimDir");
        Directory.CreateDirectory(tempArea);
        Directory.CreateDirectory(victimDir);
        var victimFile = Path.Combine(victimDir, "precious.dat");
        File.WriteAllText(victimFile, "intact");

        // Plant a malicious junction matching CleanSweep_Session_* inside %TEMP%
        var plantedJunction = Path.Combine(tempArea, $"{SelfCleanupService.SessionFolderPrefix}eviljunction");
        CreateJunction(plantedJunction, victimDir);
        Directory.SetLastWriteTimeUtc(plantedJunction, DateTime.UtcNow.AddHours(-5));

        var service = new SelfCleanupService(tempArea);
        service.CleanupAllSessionArtifacts(TimeSpan.FromHours(1));

        // Victim directory and file MUST remain 100% untouched!
        Assert.True(File.Exists(victimFile));
        Assert.Equal("intact", File.ReadAllText(victimFile));
    }

    [Fact]
    public async Task LeftoverCleaner_BlocksRecycleBinDeleteWhenDirectoryContainsNestedJunction()
    {
        var appDir = Path.Combine(_tempRoot, "AppWithNestedJunction");
        var victimDir = Path.Combine(_tempRoot, "OutsideVictim");
        Directory.CreateDirectory(appDir);
        Directory.CreateDirectory(victimDir);
        var victimFile = Path.Combine(victimDir, "keep.txt");
        File.WriteAllText(victimFile, "safe");

        var nestedJunction = Path.Combine(appDir, "SubLink");
        CreateJunction(nestedJunction, victimDir);

        var targetApp = new InstalledApp
        {
            Id = "APP:Nested",
            DisplayName = "NestedApp",
            InstallLocation = appDir
        };

        var leftover = new LeftoverItem
        {
            Id = $"DIR:{appDir}",
            AppId = targetApp.Id,
            AppDisplayName = targetApp.DisplayName,
            Category = LeftoverCategory.Directory,
            Confidence = LeftoverConfidence.Safe,
            TargetPath = appDir,
            MatchReason = "Test"
        };

        var cleaner = new LeftoverCleaner(new SafetyGuard(), new SelfCleanupService(_tempRoot));
        var summary = await cleaner.CleanAsync(
            [leftover],
            new Dictionary<string, InstalledApp> { [targetApp.Id] = targetApp },
            [],
            new CleanupOptions { UseRecycleBin = true, DryRun = false });

        Assert.Equal(1, summary.FailedCount);
        Assert.Contains("symlink/junction", summary.Results[0].Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(victimFile));
    }

    private static void CreateJunction(string linkPath, string targetPath)
    {
        var psi = new ProcessStartInfo(
            Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            $"/C mklink /J \"{linkPath}\" \"{targetPath}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var p = Process.Start(psi);
        p?.WaitForExit(3000);
        Assert.True(Directory.Exists(linkPath), $"Failed to create junction '{linkPath}' -> '{targetPath}'");
    }

    public void Dispose()
    {
        // Clean junctions first without recursing into targets
        foreach (var candidate in new[]
        {
            Path.Combine(_tempRoot, "FakeVendor"),
            Path.Combine(_tempRoot, "TempArea", $"{SelfCleanupService.SessionFolderPrefix}eviljunction"),
            Path.Combine(_tempRoot, "AppWithNestedJunction", "SubLink")
        })
        {
            try
            {
                if (Directory.Exists(candidate))
                {
                    Directory.Delete(candidate, recursive: false);
                }
            }
            catch
            {
                // Ignore.
            }
        }

        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore.
        }
    }
}
