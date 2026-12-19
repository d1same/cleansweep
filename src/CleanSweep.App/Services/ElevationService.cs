using System.Diagnostics;
using System.Security.Principal;

namespace CleanSweep.App.Services;

public static class ElevationService
{
    public static bool IsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool TryRelaunchElevated()
    {
        var exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        try
        {
            // Strict allowlist of CLI flags forwarded across the UAC boundary (never forward arbitrary untrusted args)
            var safeArgs = Environment.GetCommandLineArgs().Skip(1)
                .Where(a => a.Equals("--dry-run", StringComparison.OrdinalIgnoreCase))
                .Take(1);

            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = string.Join(" ", safeArgs),
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = true,
                Verb = "runas"
            });
            return true;
        }
        catch
        {
            // User declined UAC prompt or elevation unavailable.
            return false;
        }
    }
}
