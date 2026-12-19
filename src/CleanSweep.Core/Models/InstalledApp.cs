using Microsoft.Win32;

namespace CleanSweep.Core.Models;

public enum AppSource
{
    Win32Machine64,
    Win32Machine32,
    Win32User64,
    Win32User32,
    MicrosoftStore
}

public enum InstallerType
{
    Unknown,
    Msi,
    InnoSetup,
    Nsis,
    Squirrel,
    InstallShield,
    Appx
}

public sealed record InstalledApp
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string DisplayVersion { get; init; } = string.Empty;
    public DateTime? InstallDate { get; init; }
    public long EstimatedSizeBytes { get; init; }
    public string InstallLocation { get; init; } = string.Empty;
    public string DisplayIcon { get; init; } = string.Empty;
    public string UninstallString { get; init; } = string.Empty;
    public string QuietUninstallString { get; init; } = string.Empty;
    public string ExecutablePathHint { get; init; } = string.Empty;
    public string ProductCodeGuid { get; init; } = string.Empty;
    public string PackageFullName { get; init; } = string.Empty;
    public string PackageFamilyName { get; init; } = string.Empty;
    public AppSource Source { get; init; }
    public InstallerType InstallerType { get; init; }
    public string Architecture { get; init; } = string.Empty;
    public RegistryHive? RegistryHive { get; init; }
    public RegistryView RegistryView { get; init; } = RegistryView.Default;
    public string RegistrySubKeyPath { get; init; } = string.Empty;
    public string RegistryKeyName { get; init; } = string.Empty;
    public bool IsSystemComponent { get; init; }
    public bool IsWindowsUpdate { get; init; }
    public bool IsProtectedSystemApp { get; init; }
    public bool RequiresElevation { get; init; }

    public string FullRegistryPath =>
        RegistryHive is null || string.IsNullOrWhiteSpace(RegistrySubKeyPath)
            ? string.Empty
            : $"{FormatHive(RegistryHive.Value)}\\{RegistrySubKeyPath}";

    public bool SupportsQuietUninstall =>
        !string.IsNullOrWhiteSpace(QuietUninstallString)
        || InstallerType is InstallerType.Msi
            or InstallerType.InnoSetup
            or InstallerType.Nsis
            or InstallerType.Squirrel
            or InstallerType.Appx;

    public static string FormatHive(RegistryHive hive) => hive switch
    {
        Microsoft.Win32.RegistryHive.LocalMachine => "HKEY_LOCAL_MACHINE",
        Microsoft.Win32.RegistryHive.CurrentUser => "HKEY_CURRENT_USER",
        Microsoft.Win32.RegistryHive.ClassesRoot => "HKEY_CLASSES_ROOT",
        Microsoft.Win32.RegistryHive.Users => "HKEY_USERS",
        _ => hive.ToString()
    };
}
