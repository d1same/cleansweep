using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using CleanSweep.Core.Native;

namespace CleanSweep.Core.Execution;

/// <summary>
/// Enforces zero-footprint portable execution:
/// - Never creates AppData or Registry state.
/// - Allocates a cryptographically random, user-ACL-restricted %TEMP%\CleanSweep_Session_&lt;id&gt;
///   directory ONLY on demand (e.g. for .reg backups).
/// - Wipes all session artifacts without following symlinks/junctions (defeats %TEMP% TOCTOU attacks).
/// - Supports optional injection-proof single-EXE self-deletion (never touches parent folders!).
/// </summary>
public sealed class SelfCleanupService
{
    public const string SessionFolderPrefix = "CleanSweep_Session_";
    private const string SelfDeleteEnvVar = "CLEANSWEEP_SELF_DELETE_TARGET";

    private readonly string _tempRoot;
    private readonly List<string> _sessionFiles = [];
    private string? _sessionDir;

    public SelfCleanupService(string? tempRoot = null)
    {
        _tempRoot = string.IsNullOrWhiteSpace(tempRoot) ? Path.GetTempPath() : tempRoot;
    }

    public string? ActiveSessionDirectory => _sessionDir;
    public IReadOnlyList<string> SessionFiles => _sessionFiles;
    public bool HasSessionArtifacts => _sessionDir is not null && Directory.Exists(_sessionDir);

    public string EnsureSessionDirectory()
    {
        if (_sessionDir is null)
        {
            // 128-bit cryptographic randomness prevents session path prediction / squatting in %TEMP%
            var randomHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            _sessionDir = Path.Combine(_tempRoot, $"{SessionFolderPrefix}{randomHex}");
        }

        if (!Directory.Exists(_sessionDir))
        {
            var dirInfo = Directory.CreateDirectory(_sessionDir);
            RestrictDirectoryToCurrentUser(dirInfo);
        }
        else if ((File.GetAttributes(_sessionDir) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("Session temp directory was replaced with a reparse point; aborting.");
        }

        return _sessionDir;
    }

    public void RegisterSessionFile(string filePath)
    {
        if (!string.IsNullOrWhiteSpace(filePath) && !_sessionFiles.Contains(filePath, StringComparer.OrdinalIgnoreCase))
        {
            _sessionFiles.Add(filePath);
        }
    }

    /// <summary>
    /// Copies a session artifact (such as a .reg rollback backup) to a user-chosen destination before exit wipe.
    /// Rejects symlinked sources or destinations.
    /// </summary>
    public bool ExportSessionFile(string sourcePath, string destinationPath)
    {
        if (string.IsNullOrWhiteSpace(sourcePath) || !File.Exists(sourcePath))
        {
            return false;
        }

        if ((File.GetAttributes(sourcePath) & FileAttributes.ReparsePoint) != 0)
        {
            return false;
        }

        var destDir = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrWhiteSpace(destDir))
        {
            Directory.CreateDirectory(destDir);
        }

        File.Copy(sourcePath, destinationPath, overwrite: true);
        return true;
    }

    /// <summary>
    /// Wipes this session's temporary folder and any orphaned CleanSweep temp folders older than 1 hour
    /// without following symlinks or junctions. Leaves zero bytes behind in %TEMP%, %AppData%, or Registry.
    /// </summary>
    public int CleanupAllSessionArtifacts(TimeSpan? staleAge = null)
    {
        var removedCount = 0;

        if (!string.IsNullOrWhiteSpace(_sessionDir) && Directory.Exists(_sessionDir))
        {
            if (TryDeleteDirectoryNoSymlinks(_sessionDir))
            {
                removedCount++;
            }
        }

        _sessionFiles.Clear();
        _sessionDir = null;

        var cutoff = DateTime.UtcNow - (staleAge ?? TimeSpan.FromHours(1));
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                foreach (var dir in Directory.EnumerateDirectories(_tempRoot, $"{SessionFolderPrefix}*"))
                {
                    try
                    {
                        // Never traverse a reparse point planted in %TEMP%!
                        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }

                        var info = new DirectoryInfo(dir);
                        if (info.LastWriteTimeUtc <= cutoff && TryDeleteDirectoryNoSymlinks(dir))
                        {
                            removedCount++;
                        }
                    }
                    catch
                    {
                        // Ignore inaccessible dirs.
                    }
                }
            }
        }
        catch
        {
            // Ignore temp enumeration errors.
        }

        return removedCount;
    }

    /// <summary>
    /// Checks whether the current executable is safe to self-delete (single regular portable .exe outside a dev build tree).
    /// </summary>
    public static (bool CanSelfDelete, string Reason) CanScheduleSelfDelete(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return (false, "Executable path could not be determined.");
        }

        if (!File.Exists(exePath))
        {
            return (false, "Executable file does not exist on disk.");
        }

        try
        {
            if ((File.GetAttributes(exePath) & FileAttributes.ReparsePoint) != 0)
            {
                return (false, "Refusing to self-delete a symbolic link.");
            }
        }
        catch
        {
            return (false, "Unable to verify executable file attributes.");
        }

        if (!exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Self-delete only supports standalone .exe binaries.");
        }

        var fileName = Path.GetFileName(exePath);
        if (fileName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)
            || fileName.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Refusing to self-delete host runtime executable.");
        }

        var full = Path.GetFullPath(exePath);
        if (full.Contains(@"\bin\Debug\", StringComparison.OrdinalIgnoreCase)
            || full.Contains(@"\bin\Release\", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Running inside a build output directory; publish the portable EXE to use self-delete.");
        }

        return (true, "Ready to remove portable executable after exit.");
    }

    /// <summary>
    /// Cleans all session files immediately and spawns a detached, injection-proof System32 PowerShell
    /// helper that deletes ONLY this single regular .exe file via environment variable + [IO.File]::Delete
    /// (zero cmd.exe interpolation, zero PATH hijacking, never touches parent folder).
    /// </summary>
    public (bool Scheduled, string Message) ScheduleSelfDeleteOnExit(string? exePath = null)
    {
        var resolvedPath = exePath ?? Environment.ProcessPath;
        var (canDelete, reason) = CanScheduleSelfDelete(resolvedPath);
        if (!canDelete)
        {
            return (false, reason);
        }

        CleanupAllSessionArtifacts(TimeSpan.Zero);

        var fullPath = Path.GetFullPath(resolvedPath!);
        const string script =
            "$ErrorActionPreference='SilentlyContinue';" +
            "Start-Sleep -Seconds 2;" +
            "$t=$env:CLEANSWEEP_SELF_DELETE_TARGET;" +
            "if($t -and (Test-Path -LiteralPath $t -PathType Leaf)){" +
            "$a=[System.IO.File]::GetAttributes($t);" +
            "if(($a -band [System.IO.FileAttributes]::ReparsePoint) -eq 0){[System.IO.File]::Delete($t)}}";

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = SystemBinaryResolver.PowerShellExe,
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-WindowStyle");
            psi.ArgumentList.Add("Hidden");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);
            psi.Environment[SelfDeleteEnvVar] = fullPath;

            Process.Start(psi);
            return (true, "CleanSweep will erase its temporary files and remove its portable EXE upon exit.");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to schedule self-delete: {ex.Message}");
        }
    }

    private static void RestrictDirectoryToCurrentUser(DirectoryInfo dirInfo)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (identity.User is null)
            {
                return;
            }

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                identity.User,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Keep session directory functional even if restricted ACL setting fails on custom filesystems.
        }
    }

    private static bool TryDeleteDirectoryNoSymlinks(string path)
    {
        try
        {
            if (!Directory.Exists(path))
            {
                return true;
            }

            // Refuse to recurse into any reparse point/junction planted in %TEMP%
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            foreach (var file in Directory.EnumerateFiles(path))
            {
                File.Delete(file);
            }

            foreach (var sub in Directory.EnumerateDirectories(path))
            {
                if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                {
                    Directory.Delete(sub, recursive: false);
                }
                else
                {
                    TryDeleteDirectoryNoSymlinks(sub);
                }
            }

            Directory.Delete(path, recursive: false);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
