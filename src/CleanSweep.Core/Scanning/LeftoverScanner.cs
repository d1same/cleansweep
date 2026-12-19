using CleanSweep.Core.Models;
using CleanSweep.Core.Safety;
using Microsoft.Win32;

namespace CleanSweep.Core.Scanning;

/// <summary>
/// Configurable scan roots for <see cref="LeftoverScanner"/>. Defaults to standard Windows user/machine paths;
/// overridable for isolated automated tests without touching real OS locations.
/// </summary>
public sealed record LeftoverScanLocations
{
    public string LocalAppData { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public string RoamingAppData { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    public string ProgramData { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    public string UserProfile { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public string UserDesktop { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
    public string CommonDesktop { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
    public string UserStartMenu { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
    public string CommonStartMenu { get; init; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
    public bool ScanRegistry { get; init; } = true;
    public string RegistrySoftwarePrefix { get; init; } = "SOFTWARE";

    public string LocalLowAppData =>
        string.IsNullOrWhiteSpace(UserProfile) ? string.Empty : Path.Combine(UserProfile, "AppData", "LocalLow");

    public static LeftoverScanLocations Default { get; } = new();
}

public sealed record LeftoverScanReport(IReadOnlyList<LeftoverItem> Items, int BlockedBySafetyGuard);

/// <summary>
/// Scans strictly scoped locations for leftovers belonging to a specific uninstalled app.
/// Every candidate passes through <see cref="SafetyGuard"/> before being returned.
/// </summary>
public sealed class LeftoverScanner
{
    private readonly SafetyGuard _safetyGuard;
    private readonly LeftoverScanLocations _locations;

    public LeftoverScanner(SafetyGuard? safetyGuard = null, LeftoverScanLocations? locations = null)
    {
        _safetyGuard = safetyGuard ?? new SafetyGuard();
        _locations = locations ?? LeftoverScanLocations.Default;
    }

    public LeftoverScanReport Scan(
        InstalledApp app,
        IReadOnlyList<InstalledApp> remainingInstalledApps,
        CancellationToken cancellationToken = default)
    {
        var items = new List<LeftoverItem>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var blockedCount = 0;

        var appTokens = TokenNormalizer.GetAppNameCandidates(app.DisplayName, app.Publisher);
        var publisherCandidates = TokenNormalizer.GetPublisherCandidates(app.Publisher);
        var publisherCompacts = publisherCandidates
            .Select(TokenNormalizer.NormalizeCompact)
            .Where(s => s.Length >= 3)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // 1. Remaining InstallLocation folder (High confidence / Safe)
        var verifiedInstallLocation = string.Empty;
        if (!string.IsNullOrWhiteSpace(app.InstallLocation) && Directory.Exists(app.InstallLocation))
        {
            var decision = _safetyGuard.EvaluateFilesystemPath(app.InstallLocation, app, remainingInstalledApps, isFileTarget: false);
            if (decision.IsAllowed)
            {
                verifiedInstallLocation = SafetyEnvironment.NormalizeOrEmpty(app.InstallLocation);
                AddDirectoryLeftover(
                    items,
                    seenPaths,
                    app,
                    verifiedInstallLocation,
                    LeftoverConfidence.Safe,
                    "Remaining installation directory of uninstalled app",
                    cancellationToken);
            }
            else
            {
                blockedCount++;
            }
        }
        else if (!string.IsNullOrWhiteSpace(app.InstallLocation))
        {
            // Keep normalized install location even if already removed so we can catch broken shortcuts & Run values
            var decision = _safetyGuard.EvaluateFilesystemPath(app.InstallLocation, app, remainingInstalledApps, isFileTarget: false);
            if (decision.IsAllowed)
            {
                verifiedInstallLocation = SafetyEnvironment.NormalizeOrEmpty(app.InstallLocation);
            }
        }

        // 2. Microsoft Store (Appx) LocalState package folder
        if (app.InstallerType == InstallerType.Appx
            && !string.IsNullOrWhiteSpace(app.PackageFamilyName)
            && !string.IsNullOrWhiteSpace(_locations.LocalAppData))
        {
            var appxDataDir = Path.Combine(_locations.LocalAppData, "Packages", app.PackageFamilyName);
            if (Directory.Exists(appxDataDir))
            {
                var decision = _safetyGuard.EvaluateFilesystemPath(appxDataDir, app, remainingInstalledApps, isFileTarget: false);
                if (decision.IsAllowed)
                {
                    AddDirectoryLeftover(
                        items,
                        seenPaths,
                        app,
                        appxDataDir,
                        LeftoverConfidence.Safe,
                        $"Store app local package state ({app.PackageFamilyName})",
                        cancellationToken);
                }
                else
                {
                    blockedCount++;
                }
            }
        }

        // 3. Scoped AppData / LocalAppData / LocalLow / ProgramData folders (strict exact normalized match only)
        if (appTokens.Count > 0)
        {
            blockedCount += ScanScopedDataRoot(
                _locations.LocalAppData,
                "LocalAppData",
                LeftoverConfidence.Safe,
                app,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);

            blockedCount += ScanScopedDataRoot(
                Path.Combine(_locations.LocalAppData, "Programs"),
                "LocalAppData\\Programs",
                LeftoverConfidence.Safe,
                app,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);

            blockedCount += ScanScopedDataRoot(
                _locations.RoamingAppData,
                "Roaming AppData",
                LeftoverConfidence.Review,
                app,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);

            blockedCount += ScanScopedDataRoot(
                _locations.LocalLowAppData,
                "AppData\\LocalLow",
                LeftoverConfidence.Review,
                app,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);

            blockedCount += ScanScopedDataRoot(
                _locations.ProgramData,
                "ProgramData",
                LeftoverConfidence.Review,
                app,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);
        }

        // 4. Orphaned Desktop & Start Menu shortcuts pointing strictly to this app's InstallLocation or ExecutablePathHint
        blockedCount += ScanShortcuts(
            app,
            verifiedInstallLocation,
            remainingInstalledApps,
            items,
            seenPaths,
            cancellationToken);

        // 5. Registry leftovers (Uninstall key, Startup Run values, HKCU/HKLM Software app subkeys)
        if (_locations.ScanRegistry)
        {
            blockedCount += ScanRegistryLeftovers(
                app,
                verifiedInstallLocation,
                appTokens,
                publisherCompacts,
                remainingInstalledApps,
                items,
                seenPaths,
                cancellationToken);
        }

        return new LeftoverScanReport(items, blockedCount);
    }

    private int ScanScopedDataRoot(
        string? rootDir,
        string label,
        LeftoverConfidence baseConfidence,
        InstalledApp app,
        IReadOnlyList<string> appTokens,
        HashSet<string> publisherCompacts,
        IReadOnlyList<InstalledApp> remainingApps,
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        CancellationToken cancellationToken)
    {
        var blocked = 0;
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
        {
            return 0;
        }

        var tokenSet = new HashSet<string>(appTokens, StringComparer.OrdinalIgnoreCase);

        foreach (var childDir in EnumerateDirectoriesSafe(rootDir))
        {
            cancellationToken.ThrowIfCancellationRequested();

            var childName = Path.GetFileName(childDir);
            var childCompact = TokenNormalizer.NormalizeCompact(childName);
            if (string.IsNullOrWhiteSpace(childCompact))
            {
                continue;
            }

            // Direct app folder match: e.g. %LocalAppData%\7-Zip
            if (tokenSet.Contains(childCompact))
            {
                var decision = _safetyGuard.EvaluateFilesystemPath(childDir, app, remainingApps, isFileTarget: false);
                if (decision.IsAllowed)
                {
                    AddDirectoryLeftover(
                        items,
                        seenPaths,
                        app,
                        childDir,
                        baseConfidence,
                        $"Exact app folder match in {label}",
                        cancellationToken);
                }
                else
                {
                    blocked++;
                }

                continue;
            }

            // Publisher\App match: e.g. %AppData%\Acme\SuperTool (NEVER deletes Publisher root!)
            if (publisherCompacts.Contains(childCompact))
            {
                foreach (var grandChild in EnumerateDirectoriesSafe(childDir))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var grandName = Path.GetFileName(grandChild);
                    var grandCompact = TokenNormalizer.NormalizeCompact(grandName);
                    if (!tokenSet.Contains(grandCompact))
                    {
                        continue;
                    }

                    var decision = _safetyGuard.EvaluateFilesystemPath(grandChild, app, remainingApps, isFileTarget: false);
                    if (decision.IsAllowed)
                    {
                        AddDirectoryLeftover(
                            items,
                            seenPaths,
                            app,
                            grandChild,
                            baseConfidence,
                            $"Exact Publisher\\App folder match in {label}",
                            cancellationToken);
                    }
                    else
                    {
                        blocked++;
                    }
                }
            }
        }

        return blocked;
    }

    private int ScanShortcuts(
        InstalledApp app,
        string verifiedInstallLocation,
        IReadOnlyList<InstalledApp> remainingApps,
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        CancellationToken cancellationToken)
    {
        var blocked = 0;
        var exeHint = string.IsNullOrWhiteSpace(app.ExecutablePathHint)
            ? string.Empty
            : SafetyEnvironment.NormalizeOrEmpty(app.ExecutablePathHint);

        if (string.IsNullOrWhiteSpace(verifiedInstallLocation) && string.IsNullOrWhiteSpace(exeHint))
        {
            return 0;
        }

        var shortcutRoots = new (string? Dir, string Label, bool Recursive)[]
        {
            (_locations.UserDesktop, "Desktop", false),
            (_locations.CommonDesktop, "Public Desktop", false),
            (_locations.UserStartMenu, "Start Menu", true),
            (_locations.CommonStartMenu, "All Users Start Menu", true)
        };

        foreach (var (dir, label, recursive) in shortcutRoots)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                continue;
            }

            foreach (var lnkFile in EnumerateFilesSafe(dir, "*.lnk", recursive, maxDepth: 3))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var target = ShortcutResolver.ResolveTargetPath(lnkFile);
                if (string.IsNullOrWhiteSpace(target))
                {
                    continue;
                }

                var pointsToInstallLoc = !string.IsNullOrWhiteSpace(verifiedInstallLocation)
                    && SafetyGuard.IsSameOrDescendant(target, verifiedInstallLocation);
                var pointsToExeHint = !string.IsNullOrWhiteSpace(exeHint)
                    && SafetyGuard.PathsEqual(target, exeHint);

                if (!pointsToInstallLoc && !pointsToExeHint)
                {
                    continue;
                }

                var decision = _safetyGuard.EvaluateFilesystemPath(lnkFile, app, remainingApps, isFileTarget: true);
                if (!decision.IsAllowed)
                {
                    blocked++;
                    continue;
                }

                var normalized = SafetyEnvironment.NormalizeOrEmpty(lnkFile);
                if (!seenPaths.Add($"FILE:{normalized}"))
                {
                    continue;
                }

                long fileSize = 0;
                try
                {
                    fileSize = new FileInfo(normalized).Length;
                }
                catch
                {
                    // Ignore inaccessible size.
                }

                items.Add(new LeftoverItem
                {
                    Id = $"LNK:{normalized}",
                    AppId = app.Id,
                    AppDisplayName = app.DisplayName,
                    Category = LeftoverCategory.Shortcut,
                    Confidence = LeftoverConfidence.Safe,
                    TargetPath = normalized,
                    MatchReason = $"{label} shortcut targeting removed app ({Path.GetFileName(target)})",
                    SizeBytes = fileSize,
                    ItemCount = 1
                });
            }
        }

        return blocked;
    }

    private int ScanRegistryLeftovers(
        InstalledApp app,
        string verifiedInstallLocation,
        IReadOnlyList<string> appTokens,
        HashSet<string> publisherCompacts,
        IReadOnlyList<InstalledApp> remainingApps,
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        CancellationToken cancellationToken)
    {
        var blocked = 0;

        // 5a. Check if the app's own Uninstall registry entry still lingers
        if (app.RegistryHive is not null && !string.IsNullOrWhiteSpace(app.RegistrySubKeyPath))
        {
            if (RegistryKeyExists(app.RegistryHive.Value, app.RegistryView, app.RegistrySubKeyPath))
            {
                var decision = _safetyGuard.EvaluateRegistryTarget(
                    app.RegistryHive.Value,
                    app.RegistrySubKeyPath,
                    valueName: null,
                    app,
                    remainingApps);

                if (decision.IsAllowed)
                {
                    AddRegistryLeftover(
                        items,
                        seenPaths,
                        app,
                        app.RegistryHive.Value,
                        app.RegistryView,
                        app.RegistrySubKeyPath,
                        valueName: null,
                        LeftoverCategory.RegistryKey,
                        LeftoverConfidence.Safe,
                        "Orphaned Windows Uninstall registry entry for this app");
                }
                else
                {
                    blocked++;
                }
            }
        }

        // 5b. Check Startup Run / RunOnce values pointing strictly to this app's verified InstallLocation or Exe
        var exeHint = string.IsNullOrWhiteSpace(app.ExecutablePathHint)
            ? string.Empty
            : SafetyEnvironment.NormalizeOrEmpty(app.ExecutablePathHint);

        if (!string.IsNullOrWhiteSpace(verifiedInstallLocation) || !string.IsNullOrWhiteSpace(exeHint))
        {
            var runTargets = new (RegistryHive Hive, RegistryView View, string SubKey)[]
            {
                (RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
            };

            foreach (var (hive, view, runSubKey) in runTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                blocked += ScanRunKeyValues(hive, view, runSubKey, app, verifiedInstallLocation, exeHint, remainingApps, items, seenPaths);
            }
        }

        // 5c. Scan HKCU\Software and HKLM\SOFTWARE (64 & 32) for exact Publisher\App or App keys (Confidence = Review)
        if (appTokens.Count > 0)
        {
            var tokenSet = new HashSet<string>(appTokens, StringComparer.OrdinalIgnoreCase);
            var softwareTargets = new (RegistryHive Hive, RegistryView View, string SoftwareRoot)[]
            {
                (RegistryHive.CurrentUser, RegistryView.Registry64, _locations.RegistrySoftwarePrefix),
                (RegistryHive.LocalMachine, RegistryView.Registry64, _locations.RegistrySoftwarePrefix),
                (RegistryHive.LocalMachine, RegistryView.Registry32, $@"{_locations.RegistrySoftwarePrefix}\WOW6432Node")
            };

            foreach (var (hive, view, softwareRoot) in softwareTargets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                blocked += ScanSoftwareHive(hive, view, softwareRoot, app, tokenSet, publisherCompacts, remainingApps, items, seenPaths, cancellationToken);
            }
        }

        return blocked;
    }

    private int ScanRunKeyValues(
        RegistryHive hive,
        RegistryView view,
        string runSubKey,
        InstalledApp app,
        string verifiedInstallLocation,
        string exeHint,
        IReadOnlyList<InstalledApp> remainingApps,
        List<LeftoverItem> items,
        HashSet<string> seenPaths)
    {
        var blocked = 0;
        try
        {
            // Open using Registry64 for WOW6432Node explicit paths to avoid double redirection
            var effectiveView = runSubKey.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry64
                : view;

            using var baseKey = RegistryKey.OpenBaseKey(hive, effectiveView);
            using var runKey = baseKey.OpenSubKey(runSubKey, writable: false);
            if (runKey is null)
            {
                return 0;
            }

            foreach (var valueName in runKey.GetValueNames())
            {
                if (string.IsNullOrWhiteSpace(valueName))
                {
                    continue;
                }

                var rawCommand = runKey.GetValue(valueName)?.ToString();
                if (string.IsNullOrWhiteSpace(rawCommand))
                {
                    continue;
                }

                var matchesInstall = !string.IsNullOrWhiteSpace(verifiedInstallLocation)
                    && rawCommand.Contains(verifiedInstallLocation, StringComparison.OrdinalIgnoreCase);
                var matchesExe = !string.IsNullOrWhiteSpace(exeHint)
                    && rawCommand.Contains(exeHint, StringComparison.OrdinalIgnoreCase);

                if (!matchesInstall && !matchesExe)
                {
                    continue;
                }

                var decision = _safetyGuard.EvaluateRegistryTarget(hive, runSubKey, valueName, app, remainingApps);
                if (decision.IsAllowed)
                {
                    AddRegistryLeftover(
                        items,
                        seenPaths,
                        app,
                        hive,
                        effectiveView,
                        runSubKey,
                        valueName,
                        LeftoverCategory.StartupEntry,
                        LeftoverConfidence.Safe,
                        $"Startup entry '{valueName}' referencing removed app");
                }
                else
                {
                    blocked++;
                }
            }
        }
        catch
        {
            // Skip inaccessible registry hives safely.
        }

        return blocked;
    }

    private int ScanSoftwareHive(
        RegistryHive hive,
        RegistryView view,
        string softwareRoot,
        InstalledApp app,
        HashSet<string> tokenSet,
        HashSet<string> publisherCompacts,
        IReadOnlyList<InstalledApp> remainingApps,
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        CancellationToken cancellationToken)
    {
        var blocked = 0;
        try
        {
            var effectiveView = softwareRoot.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry64
                : view;

            using var baseKey = RegistryKey.OpenBaseKey(hive, effectiveView);
            using var swKey = baseKey.OpenSubKey(softwareRoot, writable: false);
            if (swKey is null)
            {
                return 0;
            }

            foreach (var childName in swKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                var childCompact = TokenNormalizer.NormalizeCompact(childName);
                if (string.IsNullOrWhiteSpace(childCompact))
                {
                    continue;
                }

                var childFullSubKey = $@"{softwareRoot}\{childName}";

                // Exact app match: SOFTWARE\<App>
                if (tokenSet.Contains(childCompact))
                {
                    var decision = _safetyGuard.EvaluateRegistryTarget(hive, childFullSubKey, null, app, remainingApps);
                    if (decision.IsAllowed)
                    {
                        AddRegistryLeftover(
                            items,
                            seenPaths,
                            app,
                            hive,
                            effectiveView,
                            childFullSubKey,
                            null,
                            LeftoverCategory.RegistryKey,
                            LeftoverConfidence.Review,
                            $"App settings key under {InstalledApp.FormatHive(hive)}\\{softwareRoot}");
                    }
                    else
                    {
                        blocked++;
                    }

                    continue;
                }

                // Exact Publisher\App match: SOFTWARE\<Publisher>\<App>
                if (publisherCompacts.Contains(childCompact))
                {
                    using var pubKey = OpenSubKeySafe(swKey, childName);
                    if (pubKey is null)
                    {
                        continue;
                    }

                    foreach (var grandChildName in pubKey.GetSubKeyNames())
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var grandCompact = TokenNormalizer.NormalizeCompact(grandChildName);
                        if (!tokenSet.Contains(grandCompact))
                        {
                            continue;
                        }

                        var grandFullSubKey = $@"{childFullSubKey}\{grandChildName}";
                        var decision = _safetyGuard.EvaluateRegistryTarget(hive, grandFullSubKey, null, app, remainingApps);
                        if (decision.IsAllowed)
                        {
                            AddRegistryLeftover(
                                items,
                                seenPaths,
                                app,
                                hive,
                                effectiveView,
                                grandFullSubKey,
                                null,
                                LeftoverCategory.RegistryKey,
                                LeftoverConfidence.Review,
                                $"Publisher\\App registry key under {InstalledApp.FormatHive(hive)}\\{softwareRoot}");
                        }
                        else
                        {
                            blocked++;
                        }
                    }
                }
            }
        }
        catch
        {
            // Gracefully ignore unreadable registry sections.
        }

        return blocked;
    }

    private static void AddDirectoryLeftover(
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        InstalledApp app,
        string dirPath,
        LeftoverConfidence confidence,
        string reason,
        CancellationToken cancellationToken)
    {
        var normalized = SafetyEnvironment.NormalizeOrEmpty(dirPath);
        if (!seenPaths.Add($"DIR:{normalized}"))
        {
            return;
        }

        // Prevent adding child if an ancestor is already queued for this app
        if (items.Any(existing =>
            existing.Category == LeftoverCategory.Directory
            && existing.AppId == app.Id
            && SafetyGuard.IsSameOrDescendant(normalized, existing.TargetPath)))
        {
            return;
        }

        var (sizeBytes, fileCount) = MeasureDirectorySafe(normalized, cancellationToken);
        items.Add(new LeftoverItem
        {
            Id = $"DIR:{normalized}",
            AppId = app.Id,
            AppDisplayName = app.DisplayName,
            Category = LeftoverCategory.Directory,
            Confidence = confidence,
            TargetPath = normalized,
            MatchReason = reason,
            SizeBytes = sizeBytes,
            ItemCount = Math.Max(1, fileCount)
        });
    }

    private static void AddRegistryLeftover(
        List<LeftoverItem> items,
        HashSet<string> seenPaths,
        InstalledApp app,
        RegistryHive hive,
        RegistryView view,
        string subKeyPath,
        string? valueName,
        LeftoverCategory category,
        LeftoverConfidence confidence,
        string reason)
    {
        var normalizedSub = subKeyPath.Trim('\\');
        var fullDisplay = string.IsNullOrWhiteSpace(valueName)
            ? $"{InstalledApp.FormatHive(hive)}\\{normalizedSub}"
            : $"{InstalledApp.FormatHive(hive)}\\{normalizedSub}  [{valueName}]";

        var dedupe = $"REG:{hive}:{normalizedSub}:{valueName ?? string.Empty}";
        if (!seenPaths.Add(dedupe))
        {
            return;
        }

        items.Add(new LeftoverItem
        {
            Id = dedupe,
            AppId = app.Id,
            AppDisplayName = app.DisplayName,
            Category = category,
            Confidence = confidence,
            TargetPath = fullDisplay,
            RegistryHive = hive,
            RegistryView = view,
            RegistrySubKeyPath = normalizedSub,
            RegistryValueName = valueName ?? string.Empty,
            MatchReason = reason,
            SizeBytes = 0,
            ItemCount = 1
        });
    }

    private static bool RegistryKeyExists(RegistryHive hive, RegistryView view, string subKeyPath)
    {
        try
        {
            var effectiveView = subKeyPath.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry64
                : view;

            using var baseKey = RegistryKey.OpenBaseKey(hive, effectiveView);
            using var subKey = baseKey.OpenSubKey(subKeyPath, writable: false);
            return subKey is not null;
        }
        catch
        {
            return false;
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

    private static IEnumerable<string> EnumerateDirectoriesSafe(string root)
    {
        try
        {
            return Directory.EnumerateDirectories(root).ToArray();
        }
        catch
        {
            return [];
        }
    }

    private static IEnumerable<string> EnumerateFilesSafe(string root, string pattern, bool recursive, int maxDepth)
    {
        var results = new List<string>();
        var queue = new Queue<(string Path, int Depth)>();
        queue.Enqueue((root, 0));

        while (queue.Count > 0)
        {
            var (current, depth) = queue.Dequeue();
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                results.AddRange(Directory.EnumerateFiles(current, pattern));

                if (recursive && depth < maxDepth)
                {
                    foreach (var sub in Directory.EnumerateDirectories(current))
                    {
                        queue.Enqueue((sub, depth + 1));
                    }
                }
            }
            catch
            {
                // Ignore permission errors in individual folders.
            }
        }

        return results;
    }

    private static (long Bytes, int Files) MeasureDirectorySafe(string rootDir, CancellationToken cancellationToken)
    {
        long totalBytes = 0;
        var totalFiles = 0;
        const int maxFilesToMeasure = 25_000;

        var stack = new Stack<string>();
        stack.Push(rootDir);

        while (stack.Count > 0 && totalFiles < maxFilesToMeasure)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = stack.Pop();

            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                foreach (var file in Directory.EnumerateFiles(current))
                {
                    totalFiles++;
                    try
                    {
                        totalBytes += new FileInfo(file).Length;
                    }
                    catch
                    {
                        // Ignore inaccessible file.
                    }

                    if (totalFiles >= maxFilesToMeasure)
                    {
                        break;
                    }
                }

                foreach (var sub in Directory.EnumerateDirectories(current))
                {
                    stack.Push(sub);
                }
            }
            catch
            {
                // Ignore unreadable subfolders.
            }
        }

        return (totalBytes, totalFiles);
    }
}
