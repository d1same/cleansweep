using System.Runtime.InteropServices;

namespace CleanSweep.Core.Native;

/// <summary>
/// Resolves trusted Windows OS binaries strictly from System32 / Windows directories
/// to prevent CWD/PATH binary planting when running portable binaries from Downloads or Temp.
/// </summary>
public static class SystemBinaryResolver
{
    private const uint LoadLibrarySearchSystem32 = 0x00000800;

    private static readonly HashSet<string> System32Binaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "msiexec", "msiexec.exe",
        "rundll32", "rundll32.exe",
        "regsvr32", "regsvr32.exe",
        "cmd", "cmd.exe",
        "schtasks", "schtasks.exe",
        "wscript", "wscript.exe",
        "cscript", "cscript.exe"
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDefaultDllDirectories(uint directoryFlags);

    public static string PowerShellExe =>
        Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

    public static string MsiExecExe =>
        Path.Combine(Environment.SystemDirectory, "msiexec.exe");

    public static string ExplorerExe =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");

    /// <summary>
    /// Restricts Win32 LoadLibrary search order to System32 so untrusted DLLs in Downloads\
    /// cannot hijack srclient.dll / dwmapi.dll when CleanSweep runs elevated.
    /// </summary>
    public static void HardenProcessDllSearchOrder()
    {
        try
        {
            _ = SetDefaultDllDirectories(LoadLibrarySearchSystem32);
        }
        catch
        {
            // Ignore on unsupported environments.
        }
    }

    /// <summary>
    /// If <paramref name="fileName"/> is an unqualified reference to a standard Windows OS executable
    /// (e.g. "msiexec.exe" or "powershell.exe"), pins it to its canonical absolute System32 path.
    /// </summary>
    public static string ResolveTrustedPath(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return fileName;
        }

        var trimmed = fileName.Trim().Trim('"');
        if (Path.IsPathRooted(trimmed) || trimmed.Contains('\\') || trimmed.Contains('/'))
        {
            return trimmed;
        }

        if (trimmed.Equals("powershell", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase))
        {
            return PowerShellExe;
        }

        if (trimmed.Equals("explorer", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
        {
            return ExplorerExe;
        }

        if (System32Binaries.Contains(trimmed))
        {
            var withExt = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? trimmed : trimmed + ".exe";
            return Path.Combine(Environment.SystemDirectory, withExt);
        }

        return trimmed;
    }
}
