using Microsoft.Win32;

namespace CleanSweep.Core.Models;

public enum LeftoverCategory
{
    Directory,
    File,
    RegistryKey,
    RegistryValue,
    Shortcut,
    StartupEntry
}

public enum LeftoverConfidence
{
    /// <summary>High confidence, zero collision, strictly scoped to this app. Pre-checked for cleanup.</summary>
    Safe,

    /// <summary>Medium confidence match (e.g. publisher+app AppData or Software key). Unchecked by default for user review.</summary>
    Review
}

public sealed record LeftoverItem
{
    public required string Id { get; init; }
    public required string AppId { get; init; }
    public required string AppDisplayName { get; init; }
    public required LeftoverCategory Category { get; init; }
    public required LeftoverConfidence Confidence { get; init; }

    /// <summary>Full normalized file/directory path, or full registry path (e.g. HKEY_CURRENT_USER\Software\...).</summary>
    public required string TargetPath { get; init; }

    /// <summary>For RegistryKey/RegistryValue/StartupEntry items.</summary>
    public RegistryHive? RegistryHive { get; init; }
    public RegistryView RegistryView { get; init; } = RegistryView.Default;
    public string RegistrySubKeyPath { get; init; } = string.Empty;
    public string RegistryValueName { get; init; } = string.Empty;

    /// <summary>Human-readable explanation of why this item matched the uninstalled app.</summary>
    public required string MatchReason { get; init; }

    /// <summary>Estimated size on disk in bytes (0 for registry entries).</summary>
    public long SizeBytes { get; init; }

    public int ItemCount { get; init; } = 1;

    public bool DefaultSelected => Confidence == LeftoverConfidence.Safe;

    public bool IsRegistryItem =>
        Category is LeftoverCategory.RegistryKey or LeftoverCategory.RegistryValue or LeftoverCategory.StartupEntry;

    public bool IsFilesystemItem =>
        Category is LeftoverCategory.Directory or LeftoverCategory.File or LeftoverCategory.Shortcut;
}
