using CleanSweep.Core.Execution;
using CleanSweep.Core.Models;
using CleanSweep.Core.Safety;
using Xunit;

namespace CleanSweep.Tests;

public sealed class TokenNormalizerAndCommandParserTests
{
    [Theory]
    [InlineData("7-Zip 24.08 (x64 edition)", "7-Zip")]
    [InlineData("Notepad++ (64-bit x64)", "Notepad++")]
    [InlineData("VLC media player 3.0.21", "VLC media player")]
    [InlineData("Python 3.12.4 (64-bit)", "Python")]
    public void StripVersionAndArch_ProducesCleanProductName(string input, string expected)
    {
        Assert.Equal(expected, TokenNormalizer.StripVersionAndArch(input));
    }

    [Theory]
    [InlineData("App", false)]
    [InlineData("Pro", false)]
    [InlineData("Windows Tool", false)]
    [InlineData("Microsoft", false)]
    [InlineData("Adobe", false)]
    [InlineData("7-Zip", true)]
    [InlineData("WidgetPro", true)]
    [InlineData("Mozilla Firefox", true)]
    public void IsSpecificEnoughForStandaloneMatch_RejectsGenericNames(string candidate, bool expected)
    {
        Assert.Equal(expected, TokenNormalizer.IsSpecificEnoughForStandaloneMatch(candidate));
    }

    [Fact]
    public void SplitCommandLine_HandlesUnquotedPathsWithSpacesAndQuotedPaths()
    {
        var unquoted = UninstallCommandParser.SplitCommandLine(@"C:\Program Files\My Cool App\unins000.exe /SILENT /NORESTART");
        Assert.NotNull(unquoted);
        Assert.Equal(@"C:\Program Files\My Cool App\unins000.exe", unquoted.Value.FileName);
        Assert.Equal("/SILENT /NORESTART", unquoted.Value.Arguments);

        var quoted = UninstallCommandParser.SplitCommandLine("\"C:\\Program Files (x86)\\Vendor\\App\\uninstall.exe\" --force");
        Assert.NotNull(quoted);
        Assert.Equal(@"C:\Program Files (x86)\Vendor\App\uninstall.exe", quoted.Value.FileName);
        Assert.Equal("--force", quoted.Value.Arguments);
    }

    [Fact]
    public void BuildCommand_ConvertsMsiInstallSwitchToUninstallAndAddsQuietFlags()
    {
        var msiApp = new InstalledApp
        {
            Id = "HKLM64:MsiApp",
            DisplayName = "Demo MSI App",
            InstallerType = InstallerType.Msi,
            ProductCodeGuid = "{11111111-2222-3333-4444-555555555555}",
            UninstallString = "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}"
        };

        var quietCmd = UninstallCommandParser.BuildCommand(msiApp, preferQuiet: true);
        Assert.NotNull(quietCmd);
        Assert.Equal(CleanSweep.Core.Native.SystemBinaryResolver.MsiExecExe, quietCmd.FileName, ignoreCase: true);
        Assert.Contains("/X{11111111-2222-3333-4444-555555555555}", quietCmd.Arguments);
        Assert.Contains("/qn", quietCmd.Arguments);
        Assert.True(quietCmd.IsQuiet);

        var interactiveCmd = UninstallCommandParser.BuildCommand(msiApp, preferQuiet: false);
        Assert.NotNull(interactiveCmd);
        Assert.Contains("/X{11111111-2222-3333-4444-555555555555}", interactiveCmd.Arguments);
        Assert.DoesNotContain("/qn", interactiveCmd.Arguments);
        Assert.False(interactiveCmd.IsQuiet);
    }

    [Fact]
    public void BuildCommand_PrefersExplicitQuietUninstallStringWhenAvailable()
    {
        var app = new InstalledApp
        {
            Id = "HKCU:Custom",
            DisplayName = "CustomApp",
            InstallerType = InstallerType.InnoSetup,
            UninstallString = @"C:\Apps\Custom\unins000.exe",
            QuietUninstallString = "\"C:\\Apps\\Custom\\unins000.exe\" /VERYSILENT /CLOSEAPPLICATIONS"
        };

        var cmd = UninstallCommandParser.BuildCommand(app, preferQuiet: true);
        Assert.NotNull(cmd);
        Assert.Equal(@"C:\Apps\Custom\unins000.exe", cmd.FileName);
        Assert.Equal("/VERYSILENT /CLOSEAPPLICATIONS", cmd.Arguments);
        Assert.True(cmd.IsQuiet);
    }

    [Fact]
    public void BuildCommand_AddsNsisSilentSwitch()
    {
        var app = new InstalledApp
        {
            Id = "HKLM32:NsisApp",
            DisplayName = "NsisTool",
            InstallerType = InstallerType.Nsis,
            UninstallString = @"C:\Program Files\NsisTool\uninstall.exe"
        };

        var cmd = UninstallCommandParser.BuildCommand(app, preferQuiet: true);
        Assert.NotNull(cmd);
        Assert.Equal("/S", cmd.Arguments);
        Assert.True(cmd.IsQuiet);
    }
}
