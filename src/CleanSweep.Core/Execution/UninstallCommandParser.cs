using System.Text.RegularExpressions;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;

namespace CleanSweep.Core.Execution;

public sealed record ParsedCommand(
    string FileName,
    string Arguments,
    bool IsQuiet,
    IReadOnlyList<string>? ArgumentList = null);

/// <summary>
/// Parses Windows UninstallString / QuietUninstallString entries safely, handles unquoted paths with spaces,
/// normalizes MSI /I to /X, pins system binaries to System32, validates Appx package names strictly,
/// and infers silent switches where supported.
/// </summary>
public static partial class UninstallCommandParser
{
    [GeneratedRegex(@"(/|-)[Ii](\s*\{[0-9A-Fa-f-]{36}\})", RegexOptions.Compiled)]
    private static partial Regex MsiInstallSwitchRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._+-]{3,256}$", RegexOptions.Compiled)]
    private static partial Regex SafeAppxPackageFullNameRegex();

    public static ParsedCommand? BuildCommand(InstalledApp app, bool preferQuiet)
    {
        if (app.InstallerType == InstallerType.Appx && !string.IsNullOrWhiteSpace(app.PackageFullName))
        {
            var pkg = app.PackageFullName.Trim();
            if (!SafeAppxPackageFullNameRegex().IsMatch(pkg))
            {
                return null;
            }

            // Pass Appx package removal via ArgumentList + absolute System32 PowerShell (zero shell injection / binary planting)
            return new ParsedCommand(
                SystemBinaryResolver.PowerShellExe,
                $"-NoProfile -NonInteractive -Command Remove-AppxPackage -Package {pkg}",
                IsQuiet: true,
                ArgumentList:
                [
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy", "Bypass",
                    "-Command",
                    $"Remove-AppxPackage -Package '{pkg}' -ErrorAction Stop"
                ]);
        }

        // 1. Prefer explicit QuietUninstallString when quiet mode requested
        if (preferQuiet && !string.IsNullOrWhiteSpace(app.QuietUninstallString))
        {
            var quietParsed = SplitCommandLine(app.QuietUninstallString);
            if (quietParsed is not null)
            {
                var (file, args) = NormalizeMsiCommand(quietParsed.Value.FileName, quietParsed.Value.Arguments, forceQuiet: false);
                return new ParsedCommand(SystemBinaryResolver.ResolveTrustedPath(file), args, IsQuiet: true);
            }
        }

        // 2. Fallback to UninstallString
        if (string.IsNullOrWhiteSpace(app.UninstallString))
        {
            return null;
        }

        var parsed = SplitCommandLine(app.UninstallString);
        if (parsed is null)
        {
            return null;
        }

        var (fileName, arguments) = NormalizeMsiCommand(parsed.Value.FileName, parsed.Value.Arguments, forceQuiet: false);
        var resolvedFile = SystemBinaryResolver.ResolveTrustedPath(fileName);

        if (!preferQuiet)
        {
            return new ParsedCommand(resolvedFile, arguments, IsQuiet: false);
        }

        return ApplyQuietSwitches(app, resolvedFile, arguments);
    }

    private static ParsedCommand ApplyQuietSwitches(InstalledApp app, string fileName, string arguments)
    {
        switch (app.InstallerType)
        {
            case InstallerType.Msi:
            {
                var (msiFile, msiArgs) = NormalizeMsiCommand(fileName, arguments, forceQuiet: true);
                if (!string.IsNullOrWhiteSpace(app.ProductCodeGuid)
                    && !msiArgs.Contains(app.ProductCodeGuid, StringComparison.OrdinalIgnoreCase))
                {
                    msiArgs = $"/X{app.ProductCodeGuid} /qn /norestart";
                }

                return new ParsedCommand(msiFile, msiArgs, IsQuiet: true);
            }

            case InstallerType.InnoSetup:
            {
                var args = arguments;
                if (!args.Contains("/VERYSILENT", StringComparison.OrdinalIgnoreCase)
                    && !args.Contains("/SILENT", StringComparison.OrdinalIgnoreCase))
                {
                    args = $"{args} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim();
                }

                return new ParsedCommand(fileName, args, IsQuiet: true);
            }

            case InstallerType.Nsis:
            {
                var args = arguments;
                if (!args.Contains("/S", StringComparison.Ordinal))
                {
                    args = $"{args} /S".Trim();
                }

                return new ParsedCommand(fileName, args, IsQuiet: true);
            }

            case InstallerType.Squirrel:
            {
                var args = arguments;
                if (!args.Contains("-s", StringComparison.OrdinalIgnoreCase))
                {
                    args = $"{args} -s".Trim();
                }

                return new ParsedCommand(fileName, args, IsQuiet: true);
            }

            default:
                return new ParsedCommand(fileName, arguments, IsQuiet: false);
        }
    }

    private static (string FileName, string Arguments) NormalizeMsiCommand(string fileName, string arguments, bool forceQuiet)
    {
        var isMsiExec = Path.GetFileName(fileName).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("msiexec", StringComparison.OrdinalIgnoreCase);

        if (!isMsiExec)
        {
            return (fileName, arguments);
        }

        // Convert /I{GUID} (modify/repair) to /X{GUID} (uninstall)
        var fixedArgs = MsiInstallSwitchRegex().Replace(arguments, "/X$2");

        if (forceQuiet
            && !fixedArgs.Contains("/qn", StringComparison.OrdinalIgnoreCase)
            && !fixedArgs.Contains("/quiet", StringComparison.OrdinalIgnoreCase))
        {
            fixedArgs = $"{fixedArgs} /qn /norestart".Trim();
        }

        return (fileName, fixedArgs);
    }

    public static (string FileName, string Arguments)? SplitCommandLine(string rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
        {
            return null;
        }

        var cmd = Environment.ExpandEnvironmentVariables(rawCommand.Trim());

        // Case 1: Quoted executable: "C:\Program Files\App\uninst.exe" /S
        if (cmd.StartsWith('"'))
        {
            var closeQuote = cmd.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                var exe = cmd[1..closeQuote].Trim();
                var args = cmd[(closeQuote + 1)..].Trim();
                return (exe, args);
            }
        }

        // Case 2: Unquoted path containing executable extension (.exe, .msi, .bat, .cmd, .vbs)
        // Handles "C:\Program Files\My App\unins000.exe /SILENT" properly even if file isn't on disk in unit tests!
        string[] extensions = [".exe", ".msi", ".bat", ".cmd", ".com"];
        foreach (var ext in extensions)
        {
            var idx = 0;
            while (idx < cmd.Length)
            {
                var found = cmd.IndexOf(ext, idx, StringComparison.OrdinalIgnoreCase);
                if (found < 0)
                {
                    break;
                }

                var endPos = found + ext.Length;
                if (endPos == cmd.Length || char.IsWhiteSpace(cmd[endPos]))
                {
                    var candidateExe = cmd[..endPos].Trim();
                    var candidateArgs = cmd[endPos..].Trim();
                    return (candidateExe, candidateArgs);
                }

                idx = endPos;
            }
        }

        // Case 3: Split at first whitespace (e.g. "msiexec /X{GUID}")
        var spaceIdx = cmd.IndexOf(' ');
        if (spaceIdx > 0)
        {
            return (cmd[..spaceIdx].Trim(), cmd[(spaceIdx + 1)..].Trim());
        }

        return (cmd, string.Empty);
    }
}
