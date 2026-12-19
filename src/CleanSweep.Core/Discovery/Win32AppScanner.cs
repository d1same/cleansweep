using System.Globalization;
using System.Text.RegularExpressions;
using CleanSweep.Core.Models;
using Microsoft.Win32;

namespace CleanSweep.Core.Discovery;

/// <summary>
/// Discovers installed Win32 / MSI / NSIS / Inno / Squirrel desktop applications
/// across HKLM (64-bit &amp; 32-bit WOW6432Node) and HKCU (64-bit &amp; 32-bit) Uninstall registry hives.
/// </summary>
public sealed partial class Win32AppScanner
{
    public const string UninstallSubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    [GeneratedRegex(@"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}", RegexOptions.Compiled)]
    private static partial Regex GuidRegex();

    private static readonly string[] ProtectedSystemAppPrefixes =
    [
        "Windows ",
        "Microsoft Edge WebView2",
        "Microsoft Windows Desktop Runtime",
        "Microsoft .NET ",
        "Microsoft ASP.NET ",
        "Microsoft Visual C++",
        "Update for ",
        "Security Update for ",
        "Hotfix for "
    ];

    public IReadOnlyList<InstalledApp> Scan(CancellationToken cancellationToken = default)
    {
        var results = new List<InstalledApp>();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var targets = new (RegistryHive Hive, RegistryView View, AppSource Source, string Arch, bool RequiresElevation)[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64, AppSource.Win32Machine64, "x64", true),
            (RegistryHive.LocalMachine, RegistryView.Registry32, AppSource.Win32Machine32, "x86", true),
            (RegistryHive.CurrentUser, RegistryView.Registry64, AppSource.Win32User64, "x64", false),
            (RegistryHive.CurrentUser, RegistryView.Registry32, AppSource.Win32User32, "x86", false)
        };

        foreach (var (hive, view, source, arch, requiresElevation) in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ScanHive(hive, view, source, arch, requiresElevation, seenKeys, results, cancellationToken);
        }

        return results;
    }

    private static void ScanHive(
        RegistryHive hive,
        RegistryView view,
        AppSource source,
        string arch,
        bool requiresElevation,
        HashSet<string> seenKeys,
        List<InstalledApp> results,
        CancellationToken cancellationToken)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstallKey = baseKey.OpenSubKey(UninstallSubKeyPath, writable: false);
            if (uninstallKey is null)
            {
                return;
            }

            foreach (var subKeyName in uninstallKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();

                using var appKey = OpenSubKeySafe(uninstallKey, subKeyName);
                if (appKey is null)
                {
                    continue;
                }

                var displayName = ReadString(appKey, "DisplayName").Trim();
                if (string.IsNullOrWhiteSpace(displayName))
                {
                    continue;
                }

                var uninstallString = ReadString(appKey, "UninstallString").Trim();
                var quietUninstallString = ReadString(appKey, "QuietUninstallString").Trim();
                var isSystemComponent = ReadInt(appKey, "SystemComponent") == 1;
                var releaseType = ReadString(appKey, "ReleaseType");
                var parentKeyName = ReadString(appKey, "ParentKeyName");
                var isWindowsUpdate = !string.IsNullOrWhiteSpace(parentKeyName)
                    || releaseType.Contains("Update", StringComparison.OrdinalIgnoreCase)
                    || releaseType.Contains("Hotfix", StringComparison.OrdinalIgnoreCase)
                    || subKeyName.StartsWith("KB", StringComparison.OrdinalIgnoreCase);

                // Skip pure stub entries with neither an uninstall string nor an install location
                var installLocation = NormalizePathField(ReadString(appKey, "InstallLocation"));
                if (string.IsNullOrWhiteSpace(uninstallString)
                    && string.IsNullOrWhiteSpace(quietUninstallString)
                    && string.IsNullOrWhiteSpace(installLocation))
                {
                    continue;
                }

                // HKCU 64 and HKCU 32 map to the same Uninstall key on Windows; deduplicate cleanly
                var dedupeKey = $"{hive}|{subKeyName}|{displayName}";
                if (hive == RegistryHive.CurrentUser && !seenKeys.Add(dedupeKey))
                {
                    continue;
                }

                var fullSubKeyPath = view == RegistryView.Registry32 && hive == RegistryHive.LocalMachine
                    ? $@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{subKeyName}"
                    : $@"{UninstallSubKeyPath}\{subKeyName}";

                var publisher = ReadString(appKey, "Publisher").Trim();
                var displayVersion = ReadString(appKey, "DisplayVersion").Trim();
                var displayIcon = ReadString(appKey, "DisplayIcon").Trim();
                var estimatedSizeKb = ReadLong(appKey, "EstimatedSize");
                var installDate = ParseInstallDate(ReadString(appKey, "InstallDate"), installLocation);
                var windowsInstaller = ReadInt(appKey, "WindowsInstaller") == 1;

                var productCode = ExtractProductCode(subKeyName, uninstallString, quietUninstallString);
                var installerType = DetectInstallerType(appKey, windowsInstaller, uninstallString, quietUninstallString, subKeyName);
                var exeHint = ExtractExecutableHint(displayIcon, uninstallString, installLocation);
                var isProtectedSystemApp = IsProtectedSystem(displayName, publisher, isSystemComponent, isWindowsUpdate);

                var id = $"{source}:{subKeyName}";
                results.Add(new InstalledApp
                {
                    Id = id,
                    DisplayName = displayName,
                    Publisher = publisher,
                    DisplayVersion = displayVersion,
                    InstallDate = installDate,
                    EstimatedSizeBytes = estimatedSizeKb > 0 ? estimatedSizeKb * 1024L : 0L,
                    InstallLocation = installLocation,
                    DisplayIcon = displayIcon,
                    UninstallString = uninstallString,
                    QuietUninstallString = quietUninstallString,
                    ExecutablePathHint = exeHint,
                    ProductCodeGuid = productCode,
                    Source = source,
                    InstallerType = installerType,
                    Architecture = arch,
                    RegistryHive = hive,
                    RegistryView = view,
                    RegistrySubKeyPath = fullSubKeyPath,
                    RegistryKeyName = subKeyName,
                    IsSystemComponent = isSystemComponent,
                    IsWindowsUpdate = isWindowsUpdate,
                    IsProtectedSystemApp = isProtectedSystemApp,
                    RequiresElevation = requiresElevation
                });
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Hive unavailable to current user; gracefully skip.
        }
        catch (System.Security.SecurityException)
        {
            // Hive access denied; gracefully skip.
        }
    }

    private static RegistryKey? OpenSubKeySafe(RegistryKey parent, string name)
    {
        try
        {
            return parent.OpenSubKey(name, writable: false);
        }
        catch
        {
            return null;
        }
    }

    private static string ReadString(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName);
        return raw switch
        {
            string s => s,
            string[] arr => string.Join(" ", arr),
            _ => string.Empty
        };
    }

    private static int ReadInt(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName);
        return raw switch
        {
            int i => i,
            long l => (int)l,
            string s when int.TryParse(s, out var parsed) => parsed,
            _ => 0
        };
    }

    private static long ReadLong(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName);
        return raw switch
        {
            int i when i > 0 => i,
            long l when l > 0 => l,
            string s when long.TryParse(s, out var parsed) && parsed > 0 => parsed,
            _ => 0L
        };
    }

    private static string NormalizePathField(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var trimmed = raw.Trim().Trim('"').Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return string.Empty;
        }

        try
        {
            var expanded = Environment.ExpandEnvironmentVariables(trimmed);
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(expanded));
        }
        catch
        {
            return trimmed.TrimEnd('\\', '/');
        }
    }

    private static DateTime? ParseInstallDate(string rawDate, string installLocation)
    {
        var cleaned = rawDate.Trim();
        if (cleaned.Length == 8
            && DateTime.TryParseExact(cleaned, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var exact))
        {
            return exact;
        }

        if (DateTime.TryParse(cleaned, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed)
            && parsed.Year >= 1995 && parsed.Year <= DateTime.Now.Year + 1)
        {
            return parsed;
        }

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            try
            {
                if (Directory.Exists(installLocation))
                {
                    return Directory.GetCreationTime(installLocation);
                }
            }
            catch
            {
                // Ignore filesystem permission issues during discovery.
            }
        }

        return null;
    }

    private static string ExtractProductCode(string subKeyName, string uninstallString, string quietUninstallString)
    {
        var subMatch = GuidRegex().Match(subKeyName);
        if (subMatch.Success)
        {
            return subMatch.Value.ToUpperInvariant();
        }

        var quietMatch = GuidRegex().Match(quietUninstallString);
        if (quietMatch.Success)
        {
            return quietMatch.Value.ToUpperInvariant();
        }

        var uninstMatch = GuidRegex().Match(uninstallString);
        return uninstMatch.Success ? uninstMatch.Value.ToUpperInvariant() : string.Empty;
    }

    private static InstallerType DetectInstallerType(
        RegistryKey appKey,
        bool windowsInstaller,
        string uninstallString,
        string quietUninstallString,
        string subKeyName)
    {
        var combined = $"{uninstallString} {quietUninstallString}";

        if (windowsInstaller || combined.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
        {
            return InstallerType.Msi;
        }

        if (subKeyName.EndsWith("_is1", StringComparison.OrdinalIgnoreCase)
            || !string.IsNullOrWhiteSpace(ReadString(appKey, "Inno Setup: App Path"))
            || combined.Contains("unins0", StringComparison.OrdinalIgnoreCase))
        {
            return InstallerType.InnoSetup;
        }

        if (combined.Contains("Update.exe", StringComparison.OrdinalIgnoreCase)
            && combined.Contains("--uninstall", StringComparison.OrdinalIgnoreCase))
        {
            return InstallerType.Squirrel;
        }

        if (combined.Contains("InstallShield", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("ISSetup", StringComparison.OrdinalIgnoreCase))
        {
            return InstallerType.InstallShield;
        }

        if (combined.Contains("uninstall.exe", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("uninst.exe", StringComparison.OrdinalIgnoreCase))
        {
            return InstallerType.Nsis;
        }

        return InstallerType.Unknown;
    }

    private static string ExtractExecutableHint(string displayIcon, string uninstallString, string installLocation)
    {
        var iconPath = CleanIconPath(displayIcon);
        if (!string.IsNullOrWhiteSpace(iconPath)
            && !iconPath.Contains("msiexec", StringComparison.OrdinalIgnoreCase)
            && !iconPath.Contains("shell32.dll", StringComparison.OrdinalIgnoreCase))
        {
            return iconPath;
        }

        var uninstExe = ExtractFirstPath(uninstallString);
        if (!string.IsNullOrWhiteSpace(uninstExe)
            && !uninstExe.Contains("msiexec", StringComparison.OrdinalIgnoreCase)
            && !uninstExe.Contains("rundll32", StringComparison.OrdinalIgnoreCase)
            && !uninstExe.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase))
        {
            return uninstExe;
        }

        return installLocation;
    }

    public static string CleanIconPath(string displayIcon)
    {
        if (string.IsNullOrWhiteSpace(displayIcon))
        {
            return string.Empty;
        }

        var s = displayIcon.Trim();
        if (s.StartsWith('"'))
        {
            var endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
            {
                s = s[1..endQuote];
            }
        }
        else
        {
            var commaIdx = s.LastIndexOf(',');
            if (commaIdx > 0 && int.TryParse(s[(commaIdx + 1)..].Trim(), out _))
            {
                s = s[..commaIdx];
            }
        }

        s = s.Trim().Trim('"');
        try
        {
            return Environment.ExpandEnvironmentVariables(s);
        }
        catch
        {
            return s;
        }
    }

    private static string ExtractFirstPath(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return string.Empty;
        }

        var s = command.Trim();
        if (s.StartsWith('"'))
        {
            var endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
            {
                return Environment.ExpandEnvironmentVariables(s[1..endQuote]);
            }
        }

        var exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
        {
            return Environment.ExpandEnvironmentVariables(s[..(exeIdx + 4)].Trim());
        }

        return string.Empty;
    }

    private static bool IsProtectedSystem(string displayName, string publisher, bool isSystemComponent, bool isWindowsUpdate)
    {
        if (isSystemComponent || isWindowsUpdate)
        {
            return true;
        }

        foreach (var prefix in ProtectedSystemAppPrefixes)
        {
            if (displayName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (publisher.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && (displayName.Contains("Driver", StringComparison.OrdinalIgnoreCase)
                || displayName.Contains("Redistributable", StringComparison.OrdinalIgnoreCase)
                || displayName.Contains("Windows SDK", StringComparison.OrdinalIgnoreCase)
                || displayName.Contains("WebView2", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }
}
