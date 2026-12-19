using System.Runtime.InteropServices;
using System.Text;

namespace CleanSweep.Core.Scanning;

/// <summary>
/// Resolves Windows .lnk shortcut targets via native Shell COM (IShellLinkW + IPersistFile)
/// without spawning PowerShell or external scripts.
/// </summary>
public static class ShortcutResolver
{
    private const int MaxPath = 1024;
    // SLGP_RAWPATH (0x0004): return unexpanded raw path without triggering network/DFS resolution (prevents SMB/NTLM leaks)
    private const uint SlgpRawPath = 0x0004;

    public static string? ResolveTargetPath(string lnkPath)
    {
        if (string.IsNullOrWhiteSpace(lnkPath)
            || !lnkPath.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)
            || !File.Exists(lnkPath))
        {
            return null;
        }

        // Refuse symlinked .lnk files
        try
        {
            if ((File.GetAttributes(lnkPath) & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }
        }
        catch
        {
            return null;
        }

        IShellLinkW? shellLink = null;
        try
        {
            shellLink = (IShellLinkW)(object)new ShellLinkCoClass();
            var persistFile = (IPersistFile)shellLink;
            persistFile.Load(lnkPath, 0);

            var sb = new StringBuilder(MaxPath);
            shellLink.GetPath(sb, sb.Capacity, IntPtr.Zero, SlgpRawPath);
            var target = sb.ToString().Trim();
            if (string.IsNullOrWhiteSpace(target))
            {
                return null;
            }

            var expanded = Environment.ExpandEnvironmentVariables(target);
            // Reject UNC / network / device targets to avoid SMB/NTLM leakage or remote target matching
            if (expanded.StartsWith(@"\\", StringComparison.Ordinal) || expanded.StartsWith("//", StringComparison.Ordinal))
            {
                return null;
            }

            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(expanded));
        }
        catch
        {
            return null;
        }
        finally
        {
            if (shellLink is not null && Marshal.IsComObject(shellLink))
            {
                Marshal.FinalReleaseComObject(shellLink);
            }
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private sealed class ShellLinkCoClass;

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        void IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }
}
