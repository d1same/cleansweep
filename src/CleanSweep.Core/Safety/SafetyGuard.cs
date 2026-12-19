using CleanSweep.Core.Discovery;
using CleanSweep.Core.Models;
using Microsoft.Win32;

namespace CleanSweep.Core.Safety;

/// <summary>
/// Environment roots used by <see cref="SafetyGuard"/>. Defaults to live Windows system paths;
/// overridable in tests for deterministic, isolated verification.
/// </summary>
public sealed record SafetyEnvironment
{
    public string WindowsDir { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
    public string ProgramFiles { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
    public string ProgramFilesX86 { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
    public string ProgramData { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
    public string UserProfile { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
    public string LocalAppData { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
    public string RoamingAppData { get; init; } = NormalizeOrEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
    public string TempDir { get; init; } = NormalizeOrEmpty(Path.GetTempPath());
    public string AppBaseDir { get; init; } = NormalizeOrEmpty(AppContext.BaseDirectory);

    public string LocalLowAppData =>
        string.IsNullOrWhiteSpace(UserProfile) ? string.Empty : Path.Combine(UserProfile, "AppData", "LocalLow");

    public static SafetyEnvironment Default { get; } = new();

    internal static string NormalizeOrEmpty(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path.Trim()));
        }
        catch
        {
            return path.Trim().TrimEnd('\\', '/');
        }
    }
}

/// <summary>
/// Multi-layer safety guard that strictly prevents deleting Windows OS directories,
/// user profile roots, shared vendor directories, critical registry hives, or files/keys
/// owned by any other still-installed application.
/// </summary>
public sealed class SafetyGuard
{
    private readonly SafetyEnvironment _env;

    private static readonly HashSet<string> ProtectedTopLevelDirNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "Program Files", "Program Files (x86)", "ProgramData", "Users",
        "PerfLogs", "Recovery", "System Volume Information", "$Recycle.Bin",
        "Boot", "EFI", "Windows.old", "MSOCache", "Config.Msi"
    };

    private static readonly HashSet<string> ProtectedSharedChildFolderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Windows", "Windows NT", "Windows Defender", "Windows Defender Advanced Threat Protection",
        "Windows Mail", "Windows Media Player", "Windows Photo Viewer", "Windows Portable Devices",
        "Windows Security", "Windows Sidebar", "WindowsApps", "ModifiableWindowsApps",
        "WindowsPowerShell", "PowerShell", "Common Files", "Internet Explorer", "MSBuild",
        "Reference Assemblies", "Uninstall Information", "dotnet", "Package Cache", "Packages",
        "Temp", "Temporary Internet Files", "History", "INetCache", "INetCookies",
        "ConnectedDevicesPlatform", "Comms", "D3DSCache", "CrashDumps", "Diagnostics",
        "ElevatedDiagnostics", "MicrosoftEdge", "PeerDistRepub", "Publishers", "System",
        "System32", "SysWOW64", "WinSxS", "Drivers", "Installer", "Start Menu", "Programs",
        "Startup", "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music",
        "OneDrive", "Favorites", "Links", "Contacts", "Saved Games", "Searches",
        // Major shared multi-product vendor roots (never delete vendor root; only deeper app subfolders)
        "Google", "Mozilla", "Adobe", "Apple", "Apple Computer", "Intel", "NVIDIA",
        "NVIDIA Corporation", "AMD", "ATI", "Realtek", "Oracle", "Java", "JetBrains",
        "Valve", "Steam", "Epic Games", "Autodesk", "VMware", "Citrix", "Cisco",
        "Logitech", "Razer", "Corsair", "SteelSeries", "Dell", "HP", "Hewlett-Packard",
        "Lenovo", "ASUS", "Acer", "Samsung", "Python", "Nodejs", "Git", "OpenSSH"
    };

    private static readonly HashSet<string> ProtectedRegistryRootSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Windows", "Windows NT", "Classes", "Clients", "Policies",
        "RegisteredApplications", "ODBC", "MozillaPlugins", "OpenSSH", "WOW6432Node",
        "AppDataLow", "DirectX", "Khronos", "Vulkan", "Partners", "OEM",
        "Intel", "NVIDIA Corporation", "AMD", "Realtek", "Sysinternals", "Google",
        "Adobe", "Apple Computer, Inc.", "Mozilla", "Oracle", "JetBrains", "Valve",
        "Autodesk", "VMware, Inc."
    };

    private static readonly HashSet<string> ProtectedRegistryAbsolutePrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        @"SOFTWARE\Microsoft\Windows",
        @"SOFTWARE\Microsoft\Windows NT",
        @"SOFTWARE\Microsoft\Windows Defender",
        @"SOFTWARE\Microsoft\.NETFramework",
        @"SOFTWARE\Microsoft\Cryptography",
        @"SOFTWARE\Microsoft\COM3",
        @"SOFTWARE\Microsoft\Ole",
        @"SOFTWARE\Microsoft\Rpc",
        @"SOFTWARE\Microsoft\SystemCertificates",
        @"SOFTWARE\Microsoft\PolicyManager",
        @"SOFTWARE\Microsoft\DirectX",
        @"SOFTWARE\Microsoft\Edge",
        @"SOFTWARE\Microsoft\EdgeUpdate",
        @"SOFTWARE\Policies",
        @"SOFTWARE\Classes",
        @"SOFTWARE\Clients",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows NT",
        @"SOFTWARE\WOW6432Node\Policies",
        @"SOFTWARE\WOW6432Node\Classes"
    };

    private static readonly HashSet<string> StartupRunSubKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    };

    private static readonly HashSet<string> WindowsReservedDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public SafetyGuard(SafetyEnvironment? environment = null)
    {
        _env = environment ?? SafetyEnvironment.Default;
    }

    public SafetyDecision EvaluateFilesystemPath(
        string? rawPath,
        InstalledApp targetApp,
        IReadOnlyList<InstalledApp> otherInstalledApps,
        bool isFileTarget = false)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return SafetyDecision.Block("Empty path.");
        }

        if (rawPath.Any(c => c == '\0' || char.IsControl(c)))
        {
            return SafetyDecision.Block("Control characters and null bytes are forbidden.");
        }

        var trimmed = rawPath.Trim();
        if (trimmed.Contains('*') || trimmed.Contains('?'))
        {
            return SafetyDecision.Block("Wildcards are forbidden.");
        }

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) || trimmed.StartsWith("//", StringComparison.Ordinal))
        {
            return SafetyDecision.Block("UNC and raw device paths are forbidden.");
        }

        // Reject NTFS Alternate Data Streams (e.g. C:\foo\bar.txt:stream)
        if (trimmed.Length > 2 && trimmed.IndexOf(':', 2) >= 0)
        {
            return SafetyDecision.Block("NTFS alternate data streams are forbidden.");
        }

        if (trimmed.Contains("..", StringComparison.Ordinal))
        {
            return SafetyDecision.Block("Path traversal sequences are forbidden.");
        }

        if (!Path.IsPathFullyQualified(trimmed))
        {
            return SafetyDecision.Block("Relative paths are forbidden.");
        }

        // Reject trailing dots/spaces or reserved DOS device names in any segment BEFORE trimming (Win32 path normalization bypass)
        var rawSegments = rawPath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        for (var i = 1; i < rawSegments.Length; i++)
        {
            var seg = rawSegments[i];
            if (seg.EndsWith('.') || seg.EndsWith(' '))
            {
                return SafetyDecision.Block("Trailing dot or space in path segment is forbidden.");
            }

            var stem = Path.GetFileNameWithoutExtension(seg);
            if (WindowsReservedDeviceNames.Contains(seg) || WindowsReservedDeviceNames.Contains(stem))
            {
                return SafetyDecision.Block($"Reserved Windows device name '{seg}' is forbidden.");
            }
        }

        string fullPath;
        try
        {
            fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
        }
        catch (Exception ex)
        {
            return SafetyDecision.Block($"Invalid path syntax: {ex.Message}");
        }

        // 1. Reject drive roots (e.g. "C:", "C:\")
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrWhiteSpace(root)
            || PathsEqual(fullPath, Path.TrimEndingDirectorySeparator(root)))
        {
            return SafetyDecision.Block("Drive root deletion is strictly forbidden.");
        }

        // 2. Reject anything equal to or inside %WINDIR% (C:\Windows)
        if (!string.IsNullOrWhiteSpace(_env.WindowsDir) && IsSameOrDescendant(fullPath, _env.WindowsDir))
        {
            return SafetyDecision.Block("Windows OS directory is strictly protected.");
        }

        // 3. Reject top-level protected folders directly under drive root (e.g. C:\Users, C:\ProgramData, C:\Program Files)
        var relativeToRoot = fullPath[root.Length..].TrimStart('\\', '/');
        var segments = relativeToRoot.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return SafetyDecision.Block("Drive root deletion is strictly forbidden.");
        }

        if (segments.Length == 1 && ProtectedTopLevelDirNames.Contains(segments[0]))
        {
            return SafetyDecision.Block($"System root folder '{segments[0]}' is strictly protected.");
        }

        // 4. Reject WindowsApps and Package Cache anywhere beneath them
        if (segments.Any(s =>
            s.Equals("WindowsApps", StringComparison.OrdinalIgnoreCase)
            || s.Equals("ModifiableWindowsApps", StringComparison.OrdinalIgnoreCase)
            || s.Equals("Package Cache", StringComparison.OrdinalIgnoreCase)
            || s.Equals("System32", StringComparison.OrdinalIgnoreCase)
            || s.Equals("SysWOW64", StringComparison.OrdinalIgnoreCase)
            || s.Equals("WinSxS", StringComparison.OrdinalIgnoreCase)))
        {
            return SafetyDecision.Block("Protected Windows system/package store path.");
        }

        // 5. Reject protected exact system & user shell roots
        foreach (var protectedExact in GetProtectedExactRoots())
        {
            if (PathsEqual(fullPath, protectedExact))
            {
                return SafetyDecision.Block($"Protected system/user root '{protectedExact}'.");
            }
        }

        // 6. Reject CleanSweep's own executable folder
        if (!string.IsNullOrWhiteSpace(_env.AppBaseDir)
            && !isFileTarget
            && IsSameOrDescendant(_env.AppBaseDir, fullPath))
        {
            return SafetyDecision.Block("Cannot delete CleanSweep's own directory.");
        }

        // 7. Reject direct protected children of Program Files / ProgramData / AppData roots
        //    (e.g. C:\Program Files\Common Files, C:\Program Files\Adobe, %LocalAppData%\Microsoft)
        //    Exception: Appx LocalState folder %LocalAppData%\Packages\<ExactPackageFamilyName> IS allowed for Appx apps!
        if (!isFileTarget)
        {
            var isAppxPackageData = targetApp.InstallerType == InstallerType.Appx
                && !string.IsNullOrWhiteSpace(targetApp.PackageFamilyName)
                && !string.IsNullOrWhiteSpace(_env.LocalAppData)
                && PathsEqual(fullPath, Path.Combine(_env.LocalAppData, "Packages", targetApp.PackageFamilyName));

            if (!isAppxPackageData)
            {
                foreach (var containerRoot in GetManagedContainerRoots())
                {
                    if (IsDirectChildOf(fullPath, containerRoot))
                    {
                        var childName = Path.GetFileName(fullPath);
                        if (ProtectedSharedChildFolderNames.Contains(childName))
                        {
                            return SafetyDecision.Block($"Shared/protected folder '{childName}' under '{containerRoot}' cannot be deleted directly.");
                        }
                    }
                }

                // Never allow deleting directories inside %LocalAppData%\Microsoft or %AppData%\Microsoft
                if (!string.IsNullOrWhiteSpace(_env.LocalAppData)
                    && IsSameOrDescendant(fullPath, Path.Combine(_env.LocalAppData, "Microsoft")))
                {
                    return SafetyDecision.Block("LocalAppData\\Microsoft is protected.");
                }

                if (!string.IsNullOrWhiteSpace(_env.RoamingAppData)
                    && IsSameOrDescendant(fullPath, Path.Combine(_env.RoamingAppData, "Microsoft")))
                {
                    return SafetyDecision.Block("Roaming AppData\\Microsoft is protected (only verified app shortcuts allowed).");
                }
            }
        }
        else
        {
            // For file targets under Start Menu / Desktop, ONLY allow .lnk / .url files or files inside verified app folders
            var ext = Path.GetExtension(fullPath);
            if (!string.IsNullOrWhiteSpace(_env.RoamingAppData)
                && IsSameOrDescendant(fullPath, Path.Combine(_env.RoamingAppData, "Microsoft", "Windows", "Start Menu"))
                && !ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase)
                && !ext.Equals(".url", StringComparison.OrdinalIgnoreCase))
            {
                return SafetyDecision.Block("Only verified shortcut files (.lnk/.url) may be deleted from Start Menu.");
            }
        }

        // 8. Reject symlinks / junctions / mount points on target OR ANY existing ancestor component
        //    (defeats intermediate-directory junction attacks like AppData\Local\FakeVendor -> C:\Windows\System32)
        if (HasReparsePointInPathChain(fullPath, root, isFileTarget))
        {
            return SafetyDecision.Block("Symlink/junction reparse point detected in path chain; blocked for safety.");
        }

        // 9. Cross-app collision check against every OTHER still-installed application!
        foreach (var other in otherInstalledApps)
        {
            if (string.Equals(other.Id, targetApp.Id, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(other.InstallLocation))
            {
                var otherLoc = SafetyEnvironment.NormalizeOrEmpty(other.InstallLocation);
                if (!string.IsNullOrWhiteSpace(otherLoc))
                {
                    // Block if target is same, ancestor (would wipe other app!), or descendant of another installed app
                    if (IsSameOrDescendant(otherLoc, fullPath) || IsSameOrDescendant(fullPath, otherLoc))
                    {
                        return SafetyDecision.Block($"Collides with still-installed app '{other.DisplayName}'.");
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(other.ExecutablePathHint))
            {
                var otherExe = SafetyEnvironment.NormalizeOrEmpty(other.ExecutablePathHint);
                if (!string.IsNullOrWhiteSpace(otherExe)
                    && (PathsEqual(fullPath, otherExe) || (!isFileTarget && IsSameOrDescendant(otherExe, fullPath))))
                {
                    return SafetyDecision.Block($"Contains executable of still-installed app '{other.DisplayName}'.");
                }
            }
        }

        return SafetyDecision.Allow();
    }

    public SafetyDecision EvaluateRegistryTarget(
        RegistryHive hive,
        string? rawSubKeyPath,
        string? valueName,
        InstalledApp targetApp,
        IReadOnlyList<InstalledApp> otherInstalledApps)
    {
        // Only HKCU and HKLM are ever permitted
        if (hive is not (RegistryHive.CurrentUser or RegistryHive.LocalMachine))
        {
            return SafetyDecision.Block($"Registry hive '{hive}' is strictly protected.");
        }

        if (string.IsNullOrWhiteSpace(rawSubKeyPath))
        {
            return SafetyDecision.Block("Root registry hive deletion is strictly forbidden.");
        }

        var subKey = rawSubKeyPath.Trim().Trim('\\');
        if (subKey.Contains("..", StringComparison.Ordinal))
        {
            return SafetyDecision.Block("Invalid registry path.");
        }

        // Hard-block SYSTEM, SAM, SECURITY, HARDWARE, BCD, Control Panel, Environment
        var segments = subKey.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return SafetyDecision.Block("Empty registry subkey path.");
        }

        if (!segments[0].Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase))
        {
            return SafetyDecision.Block($"Registry subtree '{segments[0]}' is strictly protected (only SOFTWARE app entries allowed).");
        }

        if (segments.Length < 2)
        {
            return SafetyDecision.Block("Cannot delete root SOFTWARE key.");
        }

        // CASE A: Exact Uninstall entry of THIS target app
        if (string.IsNullOrWhiteSpace(valueName)
            && targetApp.RegistryHive == hive
            && !string.IsNullOrWhiteSpace(targetApp.RegistrySubKeyPath)
            && subKey.Equals(targetApp.RegistrySubKeyPath.Trim('\\'), StringComparison.OrdinalIgnoreCase)
            && IsUninstallLeafKey(subKey))
        {
            return SafetyDecision.Allow("App's own Uninstall registry entry.");
        }

        // CASE B: Startup Run / RunOnce VALUE ONLY (never the key itself!)
        if (StartupRunSubKeys.Contains(subKey))
        {
            if (string.IsNullOrWhiteSpace(valueName))
            {
                return SafetyDecision.Block("Deleting the Windows Startup Run/RunOnce key itself is strictly forbidden.");
            }

            return SafetyDecision.Allow("Verified app-specific Startup Run value.");
        }

        // CASE C: App-specific SOFTWARE\<Vendor>\<App> or SOFTWARE\<App> subkey
        foreach (var protectedPrefix in ProtectedRegistryAbsolutePrefixes)
        {
            if (subKey.Equals(protectedPrefix, StringComparison.OrdinalIgnoreCase)
                || subKey.StartsWith(protectedPrefix + @"\", StringComparison.OrdinalIgnoreCase))
            {
                return SafetyDecision.Block($"Protected Windows registry path '{protectedPrefix}'.");
            }
        }

        // Strip SOFTWARE (and optional WOW6432Node) to inspect relative app segments
        var startIndex = 1;
        if (segments.Length > 1 && segments[1].Equals("WOW6432Node", StringComparison.OrdinalIgnoreCase))
        {
            startIndex = 2;
        }

        var appSegments = segments[startIndex..];
        if (appSegments.Length == 0)
        {
            return SafetyDecision.Block("Cannot delete SOFTWARE or WOW6432Node root.");
        }

        // Never delete Microsoft or OS keys under SOFTWARE
        if (appSegments[0].Equals("Microsoft", StringComparison.OrdinalIgnoreCase)
            || appSegments[0].Equals("Windows", StringComparison.OrdinalIgnoreCase)
            || appSegments[0].Equals("Windows NT", StringComparison.OrdinalIgnoreCase)
            || appSegments[0].Equals("Classes", StringComparison.OrdinalIgnoreCase)
            || appSegments[0].Equals("Policies", StringComparison.OrdinalIgnoreCase))
        {
            return SafetyDecision.Block($"Protected system registry vendor '{appSegments[0]}'.");
        }

        // If depth == 1 (SOFTWARE\<Segment0>): block protected shared vendors & generic names
        if (appSegments.Length == 1)
        {
            if (ProtectedRegistryRootSegments.Contains(appSegments[0]))
            {
                return SafetyDecision.Block($"Shared vendor registry root 'SOFTWARE\\{appSegments[0]}' cannot be deleted directly.");
            }

            if (!TokenNormalizer.IsSpecificEnoughForStandaloneMatch(appSegments[0]))
            {
                return SafetyDecision.Block($"Registry key name '{appSegments[0]}' is too generic for safe deletion.");
            }
        }

        // Cross-app collision check against other still-installed apps
        var keyLeafCompact = TokenNormalizer.NormalizeCompact(appSegments[^1]);
        var keyVendorCompact = TokenNormalizer.NormalizeCompact(appSegments[0]);

        foreach (var other in otherInstalledApps)
        {
            if (string.Equals(other.Id, targetApp.Id, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // Never delete another app's Uninstall key
            if (other.RegistryHive == hive
                && !string.IsNullOrWhiteSpace(other.RegistrySubKeyPath)
                && subKey.Equals(other.RegistrySubKeyPath.Trim('\\'), StringComparison.OrdinalIgnoreCase))
            {
                return SafetyDecision.Block($"Registry key belongs to still-installed app '{other.DisplayName}'.");
            }

            if (appSegments.Length == 1)
            {
                // If another installed app shares this exact publisher/app root, block deleting the root!
                var otherPubMatch = TokenNormalizer.GetPublisherCandidates(other.Publisher)
                    .Any(p => TokenNormalizer.NormalizeCompact(p) == keyVendorCompact);
                var otherAppMatch = TokenNormalizer.GetCollisionTokens(other.DisplayName, other.Publisher)
                    .Any(a => a == keyVendorCompact);

                if (otherPubMatch || otherAppMatch)
                {
                    return SafetyDecision.Block($"Registry root '{appSegments[0]}' is shared with still-installed app '{other.DisplayName}'.");
                }
            }
            else
            {
                // Depth >= 2: block if another installed app matches BOTH vendor and product leaf
                // (uses GetCollisionTokens so generic product names like "Studio" or "Reader" stay protected!)
                var otherAppMatch = TokenNormalizer.GetCollisionTokens(other.DisplayName, other.Publisher)
                    .Any(a => a == keyLeafCompact);
                var otherPubMatch = TokenNormalizer.GetPublisherCandidates(other.Publisher)
                    .Any(p => TokenNormalizer.NormalizeCompact(p) == keyVendorCompact);

                if (otherAppMatch && (otherPubMatch || string.IsNullOrWhiteSpace(other.Publisher)))
                {
                    return SafetyDecision.Block($"Registry subkey '{string.Join('\\', appSegments)}' collides with still-installed app '{other.DisplayName}'.");
                }
            }
        }

        return SafetyDecision.Allow();
    }

    public static bool HasReparsePointInPathChain(string fullPath, string root, bool isFileTarget)
    {
        try
        {
            var rel = fullPath[root.Length..].TrimStart('\\', '/');
            var parts = rel.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
            var current = root;

            for (var i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                var isLast = i == parts.Length - 1;

                if (isLast && isFileTarget)
                {
                    if (File.Exists(current) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
                else if (Directory.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        catch
        {
            // Fail closed if attributes cannot be safely verified
            return true;
        }
    }

    public static bool IsUninstallLeafKey(string subKeyPath)
    {
        var normalized = subKeyPath.Trim('\\');
        return (normalized.StartsWith(Win32AppScanner.UninstallSubKeyPath + @"\", StringComparison.OrdinalIgnoreCase)
                && normalized.Length > Win32AppScanner.UninstallSubKeyPath.Length + 1)
            || (normalized.StartsWith(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\", StringComparison.OrdinalIgnoreCase)
                && normalized.Length > @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\".Length);
    }

    public static bool PathsEqual(string a, string b) =>
        string.Equals(
            Path.TrimEndingDirectorySeparator(a),
            Path.TrimEndingDirectorySeparator(b),
            StringComparison.OrdinalIgnoreCase);

    public static bool IsSameOrDescendant(string candidate, string ancestor)
    {
        var c = Path.TrimEndingDirectorySeparator(candidate);
        var a = Path.TrimEndingDirectorySeparator(ancestor);
        if (string.Equals(c, a, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return c.StartsWith(a + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsDirectChildOf(string candidate, string parent)
    {
        if (string.IsNullOrWhiteSpace(parent))
        {
            return false;
        }

        var parentOfCandidate = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(candidate));
        return !string.IsNullOrWhiteSpace(parentOfCandidate) && PathsEqual(parentOfCandidate, parent);
    }

    private IEnumerable<string> GetProtectedExactRoots()
    {
        if (!string.IsNullOrWhiteSpace(_env.WindowsDir)) yield return _env.WindowsDir;
        if (!string.IsNullOrWhiteSpace(_env.ProgramFiles)) yield return _env.ProgramFiles;
        if (!string.IsNullOrWhiteSpace(_env.ProgramFilesX86)) yield return _env.ProgramFilesX86;
        if (!string.IsNullOrWhiteSpace(_env.ProgramData)) yield return _env.ProgramData;
        if (!string.IsNullOrWhiteSpace(_env.UserProfile))
        {
            yield return _env.UserProfile;
            yield return Path.Combine(_env.UserProfile, "AppData");
            yield return Path.Combine(_env.UserProfile, "Desktop");
            yield return Path.Combine(_env.UserProfile, "Documents");
            yield return Path.Combine(_env.UserProfile, "Downloads");
            yield return Path.Combine(_env.UserProfile, "Pictures");
            yield return Path.Combine(_env.UserProfile, "Videos");
            yield return Path.Combine(_env.UserProfile, "Music");
            yield return Path.Combine(_env.UserProfile, "OneDrive");
        }
        if (!string.IsNullOrWhiteSpace(_env.LocalAppData))
        {
            yield return _env.LocalAppData;
            yield return Path.Combine(_env.LocalAppData, "Packages");
            yield return Path.Combine(_env.LocalAppData, "Programs");
            yield return Path.Combine(_env.LocalAppData, "Temp");
            yield return Path.Combine(_env.LocalAppData, "Microsoft");
        }
        if (!string.IsNullOrWhiteSpace(_env.RoamingAppData))
        {
            yield return _env.RoamingAppData;
            yield return Path.Combine(_env.RoamingAppData, "Microsoft");
            yield return Path.Combine(_env.RoamingAppData, "Microsoft", "Windows", "Start Menu");
            yield return Path.Combine(_env.RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs");
            yield return Path.Combine(_env.RoamingAppData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
        }
        if (!string.IsNullOrWhiteSpace(_env.LocalLowAppData)) yield return _env.LocalLowAppData;
        if (!string.IsNullOrWhiteSpace(_env.TempDir)) yield return _env.TempDir;
    }

    private IEnumerable<string> GetManagedContainerRoots()
    {
        if (!string.IsNullOrWhiteSpace(_env.ProgramFiles)) yield return _env.ProgramFiles;
        if (!string.IsNullOrWhiteSpace(_env.ProgramFilesX86)) yield return _env.ProgramFilesX86;
        if (!string.IsNullOrWhiteSpace(_env.ProgramData)) yield return _env.ProgramData;
        if (!string.IsNullOrWhiteSpace(_env.LocalAppData))
        {
            yield return _env.LocalAppData;
            yield return Path.Combine(_env.LocalAppData, "Programs");
        }
        if (!string.IsNullOrWhiteSpace(_env.RoamingAppData)) yield return _env.RoamingAppData;
        if (!string.IsNullOrWhiteSpace(_env.LocalLowAppData)) yield return _env.LocalLowAppData;
    }
}
