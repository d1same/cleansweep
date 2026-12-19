using System.Diagnostics;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;

namespace CleanSweep.Core.Discovery;

/// <summary>
/// Discovers user-removable Microsoft Store (Appx/MSIX) applications.
/// Excludes OS frameworks, non-removable packages, and core Windows system apps.
/// </summary>
public sealed class AppxAppScanner
{
    private static readonly string[] ProtectedAppxPrefixes =
    [
        "Microsoft.Windows.",
        "Microsoft.UI.",
        "Microsoft.VCLibs",
        "Microsoft.NET.",
        "Microsoft.DesktopAppInstaller",
        "Microsoft.WindowsStore",
        "Microsoft.SecHealthUI",
        "Microsoft.AAD.",
        "Microsoft.AccountsControl",
        "Microsoft.AsyncTextService",
        "Microsoft.BioEnrollment",
        "Microsoft.CredDialogHost",
        "Microsoft.ECApp",
        "Microsoft.LockApp",
        "Microsoft.Win32WebViewHost",
        "Microsoft.WindowsAppRuntime",
        "Microsoft.Services.Store",
        "Microsoft.StorePurchaseApp",
        "Microsoft.XboxIdentityProvider",
        "MicrosoftWindows.",
        "Windows."
    ];

    public async Task<IReadOnlyList<InstalledApp>> ScanAsync(CancellationToken cancellationToken = default)
    {
        var results = new List<InstalledApp>();

        try
        {
            const string script = """
                $ErrorActionPreference = 'SilentlyContinue'
                $pkgs = Get-AppxPackage | Where-Object {
                    -not $_.IsFramework -and
                    -not $_.IsResourcePackage -and
                    -not $_.NonRemovable -and
                    $_.SignatureKind -ne 'System'
                } | Select-Object Name, PackageFullName, PackageFamilyName, Publisher, Version, Architecture, InstallLocation
                if ($pkgs) { $pkgs | ConvertTo-Json -Depth 2 -Compress } else { '[]' }
                """;

            var psi = new ProcessStartInfo
            {
                FileName = SystemBinaryResolver.PowerShellExe,
                WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);

            using var process = new Process { StartInfo = psi };

            if (!process.Start())
            {
                return results;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));

            var outputTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            var json = (await outputTask.ConfigureAwait(false)).Trim();

            if (string.IsNullOrWhiteSpace(json) || json == "[]")
            {
                return results;
            }

            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in doc.RootElement.EnumerateArray())
                {
                    var app = ParseAppxElement(el);
                    if (app is not null)
                    {
                        results.Add(app);
                    }
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var app = ParseAppxElement(doc.RootElement);
                if (app is not null)
                {
                    results.Add(app);
                }
            }
        }
        catch
        {
            // Gracefully degrade if Appx enumeration is restricted on this host.
        }

        return results;
    }

    private static InstalledApp? ParseAppxElement(JsonElement el)
    {
        var name = GetJsonString(el, "Name");
        var fullName = GetJsonString(el, "PackageFullName");
        var familyName = GetJsonString(el, "PackageFamilyName");
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(fullName))
        {
            return null;
        }

        var isProtected = ProtectedAppxPrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase));
        var installLocation = GetJsonString(el, "InstallLocation");
        var version = GetJsonString(el, "Version");
        var rawPublisher = GetJsonString(el, "Publisher");
        var arch = GetJsonString(el, "Architecture");

        var (displayName, publisherDisplay, logoPath) = ReadManifestMetadata(installLocation, name, rawPublisher);

        DateTime? installDate = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
            {
                installDate = Directory.GetCreationTime(installLocation);
            }
        }
        catch
        {
            // Ignore access errors.
        }

        return new InstalledApp
        {
            Id = $"APPX:{fullName}",
            DisplayName = displayName,
            Publisher = publisherDisplay,
            DisplayVersion = version,
            InstallDate = installDate,
            EstimatedSizeBytes = 0,
            InstallLocation = installLocation,
            DisplayIcon = logoPath,
            UninstallString = $"powershell.exe -NoProfile -Command \"Remove-AppxPackage -Package '{fullName}'\"",
            QuietUninstallString = $"powershell.exe -NoProfile -Command \"Remove-AppxPackage -Package '{fullName}'\"",
            ExecutablePathHint = logoPath,
            PackageFullName = fullName,
            PackageFamilyName = familyName,
            Source = AppSource.MicrosoftStore,
            InstallerType = InstallerType.Appx,
            Architecture = arch,
            IsSystemComponent = isProtected,
            IsProtectedSystemApp = isProtected,
            RequiresElevation = false
        };
    }

    private static (string DisplayName, string Publisher, string LogoPath) ReadManifestMetadata(
        string installLocation,
        string packageName,
        string rawPublisher)
    {
        var displayName = HumanizePackageName(packageName);
        var publisher = ExtractCommonName(rawPublisher);
        var logoPath = string.Empty;

        try
        {
            if (!string.IsNullOrWhiteSpace(installLocation))
            {
                var manifestPath = Path.Combine(installLocation, "AppxManifest.xml");
                if (File.Exists(manifestPath))
                {
                    var xmlSettings = new XmlReaderSettings
                    {
                        DtdProcessing = DtdProcessing.Prohibit,
                        XmlResolver = null,
                        MaxCharactersFromEntities = 1024,
                        MaxCharactersInDocument = 2_000_000
                    };
                    using var reader = XmlReader.Create(manifestPath, xmlSettings);
                    var doc = XDocument.Load(reader);
                    var props = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "Properties");
                    if (props is not null)
                    {
                        var manifestDisplay = props.Elements().FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value?.Trim();
                        if (!string.IsNullOrWhiteSpace(manifestDisplay)
                            && !manifestDisplay.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                        {
                            displayName = manifestDisplay;
                        }

                        var manifestPub = props.Elements().FirstOrDefault(e => e.Name.LocalName == "PublisherDisplayName")?.Value?.Trim();
                        if (!string.IsNullOrWhiteSpace(manifestPub)
                            && !manifestPub.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                        {
                            publisher = manifestPub;
                        }

                        var logoRel = props.Elements().FirstOrDefault(e => e.Name.LocalName == "Logo")?.Value?.Trim();
                        if (!string.IsNullOrWhiteSpace(logoRel))
                        {
                            logoPath = ResolveAppxLogo(installLocation, logoRel);
                        }
                    }
                }
            }
        }
        catch
        {
            // Keep humanized fallback values.
        }

        return (displayName, publisher, logoPath);
    }

    private static string ResolveAppxLogo(string installLocation, string logoRelative)
    {
        var direct = Path.Combine(installLocation, logoRelative);
        if (File.Exists(direct))
        {
            return direct;
        }

        var dir = Path.GetDirectoryName(direct);
        var stem = Path.GetFileNameWithoutExtension(direct);
        var ext = Path.GetExtension(direct);
        if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
        {
            var scaled = Directory.EnumerateFiles(dir, $"{stem}.scale-*{ext}")
                .Where(f => !f.Contains("contrast-", StringComparison.OrdinalIgnoreCase))
                .OrderBy(f => f.Length)
                .FirstOrDefault();
            if (scaled is not null)
            {
                return scaled;
            }
        }

        return string.Empty;
    }

    private static string HumanizePackageName(string packageName)
    {
        var parts = packageName.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            var last = parts[^1];
            if (last.Length >= 3)
            {
                return last;
            }
        }

        return packageName;
    }

    private static string ExtractCommonName(string rawPublisher)
    {
        if (string.IsNullOrWhiteSpace(rawPublisher))
        {
            return string.Empty;
        }

        foreach (var segment in rawPublisher.Split(','))
        {
            var trimmed = segment.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[3..].Trim();
            }
        }

        return rawPublisher;
    }

    private static string GetJsonString(JsonElement el, string prop)
    {
        if (el.TryGetProperty(prop, out var val) && val.ValueKind == JsonValueKind.String)
        {
            return val.GetString() ?? string.Empty;
        }

        return string.Empty;
    }
}
