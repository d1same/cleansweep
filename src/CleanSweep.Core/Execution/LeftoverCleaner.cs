using System.Text;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;
using CleanSweep.Core.Safety;
using Microsoft.Win32;

namespace CleanSweep.Core.Execution;

/// <summary>
/// Safely removes user-confirmed leftover files, directories, shortcuts, and registry keys/values.
/// Re-validates every single target through <see cref="SafetyGuard"/> right before deletion,
/// creates automatic .reg backups before modifying the Registry, and sends files to Recycle Bin by default.
/// </summary>
public sealed class LeftoverCleaner
{
    private readonly SafetyGuard _safetyGuard;
    private readonly SelfCleanupService _selfCleanup;

    public LeftoverCleaner(SafetyGuard? safetyGuard = null, SelfCleanupService? selfCleanup = null)
    {
        _safetyGuard = safetyGuard ?? new SafetyGuard();
        _selfCleanup = selfCleanup ?? new SelfCleanupService();
    }

    public async Task<CleanupSummary> CleanAsync(
        IReadOnlyList<LeftoverItem> selectedLeftovers,
        IReadOnlyDictionary<string, InstalledApp> appLookup,
        IReadOnlyList<InstalledApp> remainingInstalledApps,
        CleanupOptions options,
        IProgress<(int Completed, int Total, string CurrentPath)>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return await Task.Run(() => CleanCore(
            selectedLeftovers,
            appLookup,
            remainingInstalledApps,
            options,
            progress,
            cancellationToken), cancellationToken).ConfigureAwait(false);
    }

    private CleanupSummary CleanCore(
        IReadOnlyList<LeftoverItem> selectedLeftovers,
        IReadOnlyDictionary<string, InstalledApp> appLookup,
        IReadOnlyList<InstalledApp> remainingInstalledApps,
        CleanupOptions options,
        IProgress<(int Completed, int Total, string CurrentPath)>? progress,
        CancellationToken cancellationToken)
    {
        var results = new List<CleanupItemResult>(selectedLeftovers.Count);
        string? backupPath = null;
        long bytesReclaimed = 0;

        // Step 1: Create a combined UTF-16 .reg rollback backup BEFORE deleting any registry item
        var registryItems = selectedLeftovers.Where(i => i.IsRegistryItem).ToList();
        if (!options.DryRun && options.BackupRegistryBeforeDelete && registryItems.Count > 0)
        {
            backupPath = CreateRegistryBackup(registryItems);
        }

        // Step 2: Process every selected item with final SafetyGuard verification
        for (var i = 0; i < selectedLeftovers.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var item = selectedLeftovers[i];
            progress?.Report((i, selectedLeftovers.Count, item.TargetPath));

            if (!appLookup.TryGetValue(item.AppId, out var targetApp))
            {
                results.Add(new CleanupItemResult
                {
                    Item = item,
                    Succeeded = false,
                    SkippedOrDryRun = true,
                    Message = "Blocked: owning app context missing."
                });
                continue;
            }

            if (item.IsFilesystemItem)
            {
                var isFile = item.Category is LeftoverCategory.File or LeftoverCategory.Shortcut;
                var decision = _safetyGuard.EvaluateFilesystemPath(item.TargetPath, targetApp, remainingInstalledApps, isFileTarget: isFile);
                if (!decision.IsAllowed)
                {
                    results.Add(new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = false,
                        SkippedOrDryRun = true,
                        Message = $"Blocked by SafetyGuard: {decision.Reason}"
                    });
                    continue;
                }

                if (options.DryRun)
                {
                    bytesReclaimed += item.SizeBytes;
                    results.Add(new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = true,
                        Message = options.UseRecycleBin
                            ? "Dry-Run: would move to Recycle Bin."
                            : "Dry-Run: would permanently delete."
                    });
                    continue;
                }

                var fsResult = DeleteFilesystemTarget(item, isFile, options.UseRecycleBin);
                if (fsResult.Succeeded)
                {
                    bytesReclaimed += item.SizeBytes;
                }

                results.Add(fsResult);
            }
            else if (item.IsRegistryItem && item.RegistryHive is not null)
            {
                var decision = _safetyGuard.EvaluateRegistryTarget(
                    item.RegistryHive.Value,
                    item.RegistrySubKeyPath,
                    string.IsNullOrWhiteSpace(item.RegistryValueName) ? null : item.RegistryValueName,
                    targetApp,
                    remainingInstalledApps);

                if (!decision.IsAllowed)
                {
                    results.Add(new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = false,
                        SkippedOrDryRun = true,
                        Message = $"Blocked by SafetyGuard: {decision.Reason}"
                    });
                    continue;
                }

                if (options.DryRun)
                {
                    results.Add(new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = true,
                        Message = "Dry-Run: would back up to .reg and delete registry entry."
                    });
                    continue;
                }

                results.Add(DeleteRegistryTarget(item));
            }
        }

        progress?.Report((selectedLeftovers.Count, selectedLeftovers.Count, "Cleanup complete."));

        return new CleanupSummary
        {
            Results = results,
            RegistryBackupFilePath = backupPath,
            BytesReclaimed = bytesReclaimed,
            WasDryRun = options.DryRun
        };
    }

    private static CleanupItemResult DeleteFilesystemTarget(LeftoverItem item, bool isFile, bool useRecycleBin)
    {
        try
        {
            if (isFile)
            {
                if (!File.Exists(item.TargetPath))
                {
                    return new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = true,
                        Message = "Already removed."
                    };
                }
            }
            else
            {
                if (!Directory.Exists(item.TargetPath))
                {
                    return new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = true,
                        Message = "Already removed."
                    };
                }

                // Double-check reparse point right before deletion (leaf AND nested children before SHFileOperationW!)
                if ((File.GetAttributes(item.TargetPath) & FileAttributes.ReparsePoint) != 0)
                {
                    return new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = false,
                        SkippedOrDryRun = true,
                        Message = "Blocked: directory reparse point/symlink."
                    };
                }

                if (useRecycleBin && ContainsNestedReparsePoint(item.TargetPath))
                {
                    return new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = false,
                        SkippedOrDryRun = true,
                        Message = "Blocked: directory contains an internal symlink/junction."
                    };
                }
            }

            if (useRecycleBin)
            {
                var (ok, errCode) = Win32Interop.SendToRecycleBin(item.TargetPath);
                return ok
                    ? new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = false,
                        Message = "Moved to Recycle Bin."
                    }
                    : new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = false,
                        SkippedOrDryRun = false,
                        Message = $"Recycle Bin move failed (Shell error 0x{errCode:X}). File may be in use or require elevation."
                    };
            }

            if (isFile)
            {
                ClearReadOnlyAttribute(item.TargetPath);
                File.Delete(item.TargetPath);
            }
            else
            {
                DeleteDirectorySafelyNoSymlinks(item.TargetPath);
            }

            return new CleanupItemResult
            {
                Item = item,
                Succeeded = true,
                SkippedOrDryRun = false,
                Message = "Permanently deleted."
            };
        }
        catch (UnauthorizedAccessException)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = "Access denied (try running as Administrator)."
            };
        }
        catch (IOException ex)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = $"In use or locked: {ex.Message}"
            };
        }
        catch (Exception ex)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = ex.Message
            };
        }
    }

    private static bool ContainsNestedReparsePoint(string rootDir)
    {
        var stack = new Stack<string>();
        stack.Push(rootDir);
        var visited = 0;

        while (stack.Count > 0 && visited < 20_000)
        {
            var current = stack.Pop();
            visited++;
            try
            {
                foreach (var subDir in Directory.EnumerateDirectories(current))
                {
                    if ((File.GetAttributes(subDir) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }

                    stack.Push(subDir);
                }

                foreach (var file in Directory.EnumerateFiles(current))
                {
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }
            }
            catch
            {
                // Fail closed if a nested entry cannot be inspected safely
                return true;
            }
        }

        return false;
    }

    private static void DeleteDirectorySafelyNoSymlinks(string dirPath)
    {
        if ((File.GetAttributes(dirPath) & FileAttributes.ReparsePoint) != 0)
        {
            return;
        }

        foreach (var file in Directory.EnumerateFiles(dirPath))
        {
            if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
            {
                // Remove only the symlink entry itself, never follow target
                File.Delete(file);
                continue;
            }

            ClearReadOnlyAttribute(file);
            File.Delete(file);
        }

        foreach (var subDir in Directory.EnumerateDirectories(dirPath))
        {
            if ((File.GetAttributes(subDir) & FileAttributes.ReparsePoint) != 0)
            {
                // Remove only the junction/link itself without recursing into its target!
                Directory.Delete(subDir, recursive: false);
            }
            else
            {
                DeleteDirectorySafelyNoSymlinks(subDir);
            }
        }

        ClearReadOnlyAttribute(dirPath);
        Directory.Delete(dirPath, recursive: false);
    }

    private static void ClearReadOnlyAttribute(string path)
    {
        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
            }
        }
        catch
        {
            // Ignore if attributes cannot be modified.
        }
    }

    private static CleanupItemResult DeleteRegistryTarget(LeftoverItem item)
    {
        try
        {
            var hive = item.RegistryHive!.Value;
            var effectiveView = item.RegistrySubKeyPath.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry64
                : item.RegistryView;

            using var baseKey = RegistryKey.OpenBaseKey(hive, effectiveView);

            // Value-only deletion (e.g. Startup Run value — NEVER deletes the Run key!)
            if (!string.IsNullOrWhiteSpace(item.RegistryValueName))
            {
                using var key = baseKey.OpenSubKey(item.RegistrySubKeyPath, writable: true);
                if (key is null)
                {
                    return new CleanupItemResult
                    {
                        Item = item,
                        Succeeded = true,
                        SkippedOrDryRun = true,
                        Message = "Already removed."
                    };
                }

                key.DeleteValue(item.RegistryValueName, throwOnMissingValue: false);
                return new CleanupItemResult
                {
                    Item = item,
                    Succeeded = true,
                    SkippedOrDryRun = false,
                    Message = $"Deleted registry value '{item.RegistryValueName}'."
                };
            }

            // Key tree deletion
            var lastSlash = item.RegistrySubKeyPath.LastIndexOf('\\');
            if (lastSlash <= 0)
            {
                return new CleanupItemResult
                {
                    Item = item,
                    Succeeded = false,
                    SkippedOrDryRun = true,
                    Message = "Blocked: cannot delete top-level registry key."
                };
            }

            var parentPath = item.RegistrySubKeyPath[..lastSlash];
            var leafName = item.RegistrySubKeyPath[(lastSlash + 1)..];

            using var parentKey = baseKey.OpenSubKey(parentPath, writable: true);
            if (parentKey is null)
            {
                return new CleanupItemResult
                {
                    Item = item,
                    Succeeded = true,
                    SkippedOrDryRun = true,
                    Message = "Already removed."
                };
            }

            parentKey.DeleteSubKeyTree(leafName, throwOnMissingSubKey: false);
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = true,
                SkippedOrDryRun = false,
                Message = "Deleted registry key."
            };
        }
        catch (UnauthorizedAccessException)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = "Access denied (try running as Administrator)."
            };
        }
        catch (System.Security.SecurityException)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = "Security permission denied (requires Administrator)."
            };
        }
        catch (Exception ex)
        {
            return new CleanupItemResult
            {
                Item = item,
                Succeeded = false,
                SkippedOrDryRun = false,
                Message = ex.Message
            };
        }
    }

    private string? CreateRegistryBackup(IReadOnlyList<LeftoverItem> registryItems)
    {
        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("Windows Registry Editor Version 5.00");
            sb.AppendLine($"; CleanSweep Automatic Registry Backup - {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine();

            var exportedAny = false;
            foreach (var item in registryItems)
            {
                if (item.RegistryHive is null)
                {
                    continue;
                }

                var effectiveView = item.RegistrySubKeyPath.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                    ? RegistryView.Registry64
                    : item.RegistryView;

                using var baseKey = RegistryKey.OpenBaseKey(item.RegistryHive.Value, effectiveView);
                using var subKey = baseKey.OpenSubKey(item.RegistrySubKeyPath, writable: false);
                if (subKey is null)
                {
                    continue;
                }

                var hiveName = InstalledApp.FormatHive(item.RegistryHive.Value);
                if (!string.IsNullOrWhiteSpace(item.RegistryValueName))
                {
                    var val = subKey.GetValue(item.RegistryValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (val is not null)
                    {
                        var kind = subKey.GetValueKind(item.RegistryValueName);
                        sb.AppendLine($"[{hiveName}\\{item.RegistrySubKeyPath}]");
                        sb.AppendLine(FormatRegValueLine(item.RegistryValueName, val, kind));
                        sb.AppendLine();
                        exportedAny = true;
                    }
                }
                else
                {
                    ExportKeyRecursive(sb, subKey, $"{hiveName}\\{item.RegistrySubKeyPath}", depth: 0);
                    exportedAny = true;
                }
            }

            if (!exportedAny)
            {
                return null;
            }

            var sessionDir = _selfCleanup.EnsureSessionDirectory();
            var fileName = $"CleanSweep_RegistryBackup_{DateTime.Now:yyyyMMdd_HHmmss}.reg";
            var fullPath = Path.Combine(sessionDir, fileName);
            File.WriteAllText(fullPath, sb.ToString(), Encoding.Unicode);
            _selfCleanup.RegisterSessionFile(fullPath);
            return fullPath;
        }
        catch
        {
            return null;
        }
    }

    private const int MaxBackupKeys = 5_000;
    private const int MaxBackupChars = 12_500_000; // ~25 MB UTF-16 safety cap

    private static void ExportKeyRecursive(StringBuilder sb, RegistryKey key, string fullRegPath, int depth)
    {
        var exportedKeys = 0;
        ExportKeyRecursiveBounded(sb, key, fullRegPath, depth, ref exportedKeys);
    }

    private static void ExportKeyRecursiveBounded(StringBuilder sb, RegistryKey key, string fullRegPath, int depth, ref int exportedKeys)
    {
        if (depth > 25 || exportedKeys >= MaxBackupKeys || sb.Length >= MaxBackupChars)
        {
            return;
        }

        exportedKeys++;
        sb.AppendLine($"[{fullRegPath}]");
        foreach (var valueName in key.GetValueNames())
        {
            if (sb.Length >= MaxBackupChars)
            {
                break;
            }

            var val = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (val is null)
            {
                continue;
            }

            var kind = key.GetValueKind(valueName);
            sb.AppendLine(FormatRegValueLine(valueName, val, kind));
        }

        sb.AppendLine();

        foreach (var childName in key.GetSubKeyNames())
        {
            if (exportedKeys >= MaxBackupKeys || sb.Length >= MaxBackupChars)
            {
                break;
            }

            try
            {
                using var child = key.OpenSubKey(childName, writable: false);
                if (child is not null)
                {
                    ExportKeyRecursiveBounded(sb, child, $"{fullRegPath}\\{childName}", depth + 1, ref exportedKeys);
                }
            }
            catch
            {
                // Skip unreadable subkeys during backup.
            }
        }
    }

    private static string FormatRegValueLine(string name, object value, RegistryValueKind kind)
    {
        var formattedName = string.IsNullOrEmpty(name)
            ? "@"
            : $"\"{EscapeRegString(name)}\"";

        return kind switch
        {
            RegistryValueKind.String => $"{formattedName}=\"{EscapeRegString(value.ToString() ?? string.Empty)}\"",
            RegistryValueKind.DWord => $"{formattedName}=dword:{Convert.ToUInt32(value):x8}",
            RegistryValueKind.QWord => $"{formattedName}=hex(b):{FormatBytes(BitConverter.GetBytes(Convert.ToInt64(value)))}",
            RegistryValueKind.Binary when value is byte[] bytes => $"{formattedName}=hex:{FormatBytes(bytes)}",
            RegistryValueKind.ExpandString => $"{formattedName}=hex(2):{FormatBytes(Encoding.Unicode.GetBytes((value.ToString() ?? string.Empty) + '\0'))}",
            RegistryValueKind.MultiString when value is string[] arr => $"{formattedName}=hex(7):{FormatBytes(Encoding.Unicode.GetBytes(string.Join('\0', arr) + "\0\0"))}",
            _ => $"{formattedName}=\"{EscapeRegString(value.ToString() ?? string.Empty)}\""
        };
    }

    private static string EscapeRegString(string input) =>
        input.Replace("\\", "\\\\").Replace("\"", "\\\"");

    private static string FormatBytes(byte[] bytes) =>
        string.Join(",", bytes.Select(b => b.ToString("x2")));
}
