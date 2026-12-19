namespace CleanSweep.Core.Models;

public sealed record SafetyDecision(bool IsAllowed, string Reason)
{
    public static SafetyDecision Allow(string reason = "Verified app-scoped target") => new(true, reason);
    public static SafetyDecision Block(string reason) => new(false, reason);
}

public enum BatchItemStatus
{
    Pending,
    CreatingRestorePoint,
    Uninstalling,
    WaitingForCompletion,
    ScanningLeftovers,
    Completed,
    ForceRemoved,
    Skipped,
    Failed
}

public sealed record BatchUninstallOptions
{
    public bool PreferQuietUninstall { get; init; } = true;
    public bool FallbackToInteractiveIfQuietFails { get; init; } = true;
    public bool CreateRestorePoint { get; init; } = true;
    public bool DryRun { get; init; }
    public bool ForceRemoveIfUninstallerFails { get; init; }
    public TimeSpan PerAppTimeout { get; init; } = TimeSpan.FromMinutes(10);
}

public sealed record BatchAppProgress
{
    public required InstalledApp App { get; init; }
    public required BatchItemStatus Status { get; init; }
    public string Message { get; init; } = string.Empty;
    public int? ExitCode { get; init; }
    public int LeftoversFound { get; init; }
    public int BlockedBySafetyGuard { get; init; }
}

public sealed record BatchUninstallResult
{
    public required IReadOnlyList<BatchAppProgress> AppResults { get; init; }
    public required IReadOnlyList<LeftoverItem> Leftovers { get; init; }
    public int TotalBlockedBySafetyGuard { get; init; }
    public bool RestorePointCreated { get; init; }
    public string RestorePointStatus { get; init; } = string.Empty;
    public bool WasDryRun { get; init; }
}

public sealed record CleanupOptions
{
    public bool UseRecycleBin { get; init; } = true;
    public bool BackupRegistryBeforeDelete { get; init; } = true;
    public bool DryRun { get; init; }
}

public sealed record CleanupItemResult
{
    public required LeftoverItem Item { get; init; }
    public required bool Succeeded { get; init; }
    public required bool SkippedOrDryRun { get; init; }
    public string Message { get; init; } = string.Empty;
}

public sealed record CleanupSummary
{
    public required IReadOnlyList<CleanupItemResult> Results { get; init; }
    public string? RegistryBackupFilePath { get; init; }
    public long BytesReclaimed { get; init; }
    public int SucceededCount => Results.Count(r => r.Succeeded);
    public int FailedCount => Results.Count(r => !r.Succeeded);
    public bool WasDryRun { get; init; }
}
