using CleanSweep.Core.Models;
using CleanSweep.Core.Safety;
using Microsoft.Win32;
using Xunit;

namespace CleanSweep.Tests;

public sealed class SafetyGuardTests
{
    private static readonly SafetyEnvironment TestEnv = new()
    {
        WindowsDir = @"C:\Windows",
        ProgramFiles = @"C:\Program Files",
        ProgramFilesX86 = @"C:\Program Files (x86)",
        ProgramData = @"C:\ProgramData",
        UserProfile = @"C:\Users\Alice",
        LocalAppData = @"C:\Users\Alice\AppData\Local",
        RoamingAppData = @"C:\Users\Alice\AppData\Roaming",
        TempDir = @"C:\Users\Alice\AppData\Local\Temp",
        AppBaseDir = @"C:\Tools\CleanSweep"
    };

    private static readonly InstalledApp SampleTargetApp = new()
    {
        Id = "HKLM64:WidgetPro",
        DisplayName = "Acme WidgetPro 2.4",
        Publisher = "Acme Labs",
        InstallLocation = @"C:\Program Files\Acme Labs\WidgetPro",
        ExecutablePathHint = @"C:\Program Files\Acme Labs\WidgetPro\widgetpro.exe",
        RegistryHive = RegistryHive.LocalMachine,
        RegistryView = RegistryView.Registry64,
        RegistrySubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WidgetPro",
        RegistryKeyName = "WidgetPro",
        Source = AppSource.Win32Machine64,
        InstallerType = InstallerType.InnoSetup
    };

    [Theory]
    [InlineData(@"C:\")]
    [InlineData(@"C:\Windows")]
    [InlineData(@"C:\Windows\System32")]
    [InlineData(@"C:\Windows\System32\drivers")]
    [InlineData(@"C:\Program Files")]
    [InlineData(@"C:\Program Files (x86)")]
    [InlineData(@"C:\Program Files\Common Files")]
    [InlineData(@"C:\Program Files\Microsoft")]
    [InlineData(@"C:\Program Files\Adobe")]
    [InlineData(@"C:\Program Files\WindowsApps\SomeApp")]
    [InlineData(@"C:\ProgramData")]
    [InlineData(@"C:\ProgramData\Package Cache\{1234}")]
    [InlineData(@"C:\Users")]
    [InlineData(@"C:\Users\Alice")]
    [InlineData(@"C:\Users\Alice\Desktop")]
    [InlineData(@"C:\Users\Alice\Documents")]
    [InlineData(@"C:\Users\Alice\AppData")]
    [InlineData(@"C:\Users\Alice\AppData\Local")]
    [InlineData(@"C:\Users\Alice\AppData\Roaming")]
    [InlineData(@"C:\Users\Alice\AppData\Local\Microsoft\Edge")]
    [InlineData(@"C:\Users\Alice\AppData\Roaming\Microsoft\Windows")]
    [InlineData(@"C:\Tools\CleanSweep")]
    [InlineData(@"\\server\share\folder")]
    [InlineData(@"C:\Program Files\Acme\..\Windows")]
    [InlineData(@"C:\Program Files\Acme\*")]
    [InlineData(@"relative\path\app")]
    public void EvaluateFilesystemPath_BlocksAllProtectedWindowsAndUnsafePaths(string dangerousPath)
    {
        var guard = new SafetyGuard(TestEnv);

        var decision = guard.EvaluateFilesystemPath(dangerousPath, SampleTargetApp, [], isFileTarget: false);

        Assert.False(decision.IsAllowed, $"Expected '{dangerousPath}' to be BLOCKED, but was allowed: {decision.Reason}");
    }

    [Theory]
    [InlineData(@"C:\Program Files\Acme Labs\WidgetPro")]
    [InlineData(@"C:\Program Files\Adobe\Adobe Acrobat Reader")]
    [InlineData(@"C:\Users\Alice\AppData\Local\WidgetPro")]
    [InlineData(@"C:\Users\Alice\AppData\Roaming\Acme Labs\WidgetPro")]
    [InlineData(@"C:\ProgramData\Acme Labs\WidgetPro")]
    public void EvaluateFilesystemPath_AllowsScopedAppDirectories(string validAppPath)
    {
        var guard = new SafetyGuard(TestEnv);

        var decision = guard.EvaluateFilesystemPath(validAppPath, SampleTargetApp, [], isFileTarget: false);

        Assert.True(decision.IsAllowed, $"Expected '{validAppPath}' to be allowed, but blocked: {decision.Reason}");
    }

    [Fact]
    public void EvaluateFilesystemPath_BlocksParentAndSiblingWhenAnotherAppIsStillInstalled()
    {
        var guard = new SafetyGuard(TestEnv);
        var siblingApp = new InstalledApp
        {
            Id = "HKLM64:AcmeStudio",
            DisplayName = "Acme Studio",
            Publisher = "Acme Labs",
            InstallLocation = @"C:\Program Files\Acme Labs\Studio",
            ExecutablePathHint = @"C:\Program Files\Acme Labs\Studio\studio.exe",
            Source = AppSource.Win32Machine64
        };

        // Deleting shared vendor parent MUST be blocked because Acme Studio still lives inside it
        var parentDecision = guard.EvaluateFilesystemPath(@"C:\Program Files\Acme Labs", SampleTargetApp, [siblingApp]);
        Assert.False(parentDecision.IsAllowed);

        // Deleting sibling app folder MUST be blocked
        var siblingDecision = guard.EvaluateFilesystemPath(@"C:\Program Files\Acme Labs\Studio", SampleTargetApp, [siblingApp]);
        Assert.False(siblingDecision.IsAllowed);

        // Deleting ONLY WidgetPro's own folder IS allowed
        var ownDecision = guard.EvaluateFilesystemPath(@"C:\Program Files\Acme Labs\WidgetPro", SampleTargetApp, [siblingApp]);
        Assert.True(ownDecision.IsAllowed);
    }

    [Fact]
    public void EvaluateFilesystemPath_BlocksDirectorySymlinkOrJunction()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"CleanSweep_SymTest_{Guid.NewGuid():N}");
        var realTarget = Path.Combine(tempRoot, "ProtectedTarget");
        var junctionDir = Path.Combine(tempRoot, "AppFolderJunction");
        Directory.CreateDirectory(realTarget);

        try
        {
            Directory.CreateSymbolicLink(junctionDir, realTarget);
        }
        catch
        {
            // Fallback to directory junction via mklink /J (works without admin Developer Mode)
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", $"/C mklink /J \"{junctionDir}\" \"{realTarget}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var p = System.Diagnostics.Process.Start(psi);
            p?.WaitForExit(3000);
        }

        try
        {
            Assert.True(Directory.Exists(junctionDir));
            var guard = new SafetyGuard(TestEnv);
            var decision = guard.EvaluateFilesystemPath(junctionDir, SampleTargetApp, []);

            Assert.False(decision.IsAllowed);
            Assert.Contains("reparse", decision.Reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(junctionDir)) Directory.Delete(junctionDir, false);
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Theory]
    [InlineData(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\Tcpip", null)]
    [InlineData(RegistryHive.LocalMachine, @"SAM\Domains", null)]
    [InlineData(RegistryHive.LocalMachine, @"SECURITY\Policy", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Classes\exefile", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft", null)]
    [InlineData(RegistryHive.LocalMachine, @"SOFTWARE\Adobe", null)]
    [InlineData(RegistryHive.CurrentUser, @"Control Panel\Desktop", null)]
    [InlineData(RegistryHive.CurrentUser, @"Environment", null)]
    [InlineData(RegistryHive.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", null)]
    [InlineData(RegistryHive.CurrentUser, @"SOFTWARE\Google", null)]
    [InlineData(RegistryHive.CurrentUser, @"SOFTWARE\App", null)]
    [InlineData(RegistryHive.ClassesRoot, @"SOFTWARE\WidgetPro", null)]
    public void EvaluateRegistryTarget_BlocksAllCriticalSystemAndSharedRegistryKeys(
        RegistryHive hive,
        string subKey,
        string? valueName)
    {
        var guard = new SafetyGuard(TestEnv);

        var decision = guard.EvaluateRegistryTarget(hive, subKey, valueName, SampleTargetApp, []);

        Assert.False(decision.IsAllowed, $"Expected '{hive}\\{subKey}' to be BLOCKED, but was allowed: {decision.Reason}");
    }

    [Fact]
    public void EvaluateRegistryTarget_AllowsAppOwnUninstallKeyStartupValueAndScopedSoftwareKey()
    {
        var guard = new SafetyGuard(TestEnv);

        // App's own Uninstall key
        Assert.True(guard.EvaluateRegistryTarget(
            RegistryHive.LocalMachine,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WidgetPro",
            valueName: null,
            SampleTargetApp,
            []).IsAllowed);

        // Specific Startup Run VALUE (never the Run key itself)
        Assert.True(guard.EvaluateRegistryTarget(
            RegistryHive.CurrentUser,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            valueName: "WidgetProTray",
            SampleTargetApp,
            []).IsAllowed);

        // App-scoped SOFTWARE\Vendor\App key
        Assert.True(guard.EvaluateRegistryTarget(
            RegistryHive.CurrentUser,
            @"SOFTWARE\Acme Labs\WidgetPro",
            valueName: null,
            SampleTargetApp,
            []).IsAllowed);
    }

    [Fact]
    public void EvaluateRegistryTarget_BlocksRegistryKeyOwnedByStillInstalledApp()
    {
        var guard = new SafetyGuard(TestEnv);
        var sibling = new InstalledApp
        {
            Id = "HKLM64:AcmeStudio",
            DisplayName = "Acme Studio",
            Publisher = "Acme Labs",
            RegistryHive = RegistryHive.LocalMachine,
            RegistrySubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeStudio",
            Source = AppSource.Win32Machine64
        };

        // Sibling Uninstall key blocked
        Assert.False(guard.EvaluateRegistryTarget(
            RegistryHive.LocalMachine,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AcmeStudio",
            null,
            SampleTargetApp,
            [sibling]).IsAllowed);

        // Shared publisher root SOFTWARE\Acme Labs blocked
        Assert.False(guard.EvaluateRegistryTarget(
            RegistryHive.CurrentUser,
            @"SOFTWARE\Acme Labs",
            null,
            SampleTargetApp,
            [sibling]).IsAllowed);

        // Sibling subkey SOFTWARE\Acme Labs\Studio blocked
        Assert.False(guard.EvaluateRegistryTarget(
            RegistryHive.CurrentUser,
            @"SOFTWARE\Acme Labs\Studio",
            null,
            SampleTargetApp,
            [sibling]).IsAllowed);

        // Target app's own subkey SOFTWARE\Acme Labs\WidgetPro allowed
        Assert.True(guard.EvaluateRegistryTarget(
            RegistryHive.CurrentUser,
            @"SOFTWARE\Acme Labs\WidgetPro",
            null,
            SampleTargetApp,
            [sibling]).IsAllowed);
    }
}
