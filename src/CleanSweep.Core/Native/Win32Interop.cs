using System.Runtime.InteropServices;

namespace CleanSweep.Core.Native;

public static partial class Win32Interop
{
    private const uint FoDelete = 0x0003;
    private const ushort FofSilent = 0x0004;
    private const ushort FofNoConfirmation = 0x0010;
    private const ushort FofAllowUndo = 0x0040;
    private const ushort FofNoErrorUi = 0x0400;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SHFILEOPSTRUCT
    {
        public IntPtr hwnd;
        public uint wFunc;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string pFrom;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? pTo;
        public ushort fFlags;
        [MarshalAs(UnmanagedType.Bool)]
        public bool fAnyOperationsAborted;
        public IntPtr hNameMappings;
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? lpszProgressTitle;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHFileOperationW(ref SHFILEOPSTRUCT lpFileOp);

    /// <summary>
    /// Moves a file or directory to the Windows Recycle Bin safely so deletions remain reversible.
    /// </summary>
    public static (bool Success, int ErrorCode) SendToRecycleBin(string path)
    {
        var op = new SHFILEOPSTRUCT
        {
            hwnd = IntPtr.Zero,
            wFunc = FoDelete,
            // SHFileOperation requires double-null-terminated string list
            pFrom = path + '\0' + '\0',
            pTo = null,
            fFlags = FofAllowUndo | FofNoConfirmation | FofNoErrorUi | FofSilent,
            fAnyOperationsAborted = false,
            hNameMappings = IntPtr.Zero,
            lpszProgressTitle = null
        };

        var result = SHFileOperationW(ref op);
        return (result == 0 && !op.fAnyOperationsAborted, result);
    }

    // --- Windows System Restore (SrClient.dll) ---
    private const uint BeginSystemChange = 100;
    private const uint ApplicationUninstall = 1;
    private const int MaxDescW = 256;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RESTOREPOINTINFOW
    {
        public uint dwEventType;
        public uint dwRestorePtType;
        public long llSequenceNumber;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxDescW)]
        public string szDescription;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct STATEMGRSTATUS
    {
        public uint nStatus;
        public long llSequenceNumber;
    }

    [DllImport("srclient.dll", CharSet = CharSet.Unicode, EntryPoint = "SRSetRestorePointW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SRSetRestorePointW(ref RESTOREPOINTINFOW pRestorePtSpec, out STATEMGRSTATUS pSMgrStatus);

    public static (bool Created, string StatusMessage) CreateRestorePoint(string description)
    {
        try
        {
            var truncated = description.Length >= MaxDescW ? description[..(MaxDescW - 1)] : description;
            var info = new RESTOREPOINTINFOW
            {
                dwEventType = BeginSystemChange,
                dwRestorePtType = ApplicationUninstall,
                llSequenceNumber = 0,
                szDescription = truncated
            };

            var ok = SRSetRestorePointW(ref info, out var status);
            if (ok && status.nStatus == 0)
            {
                return (true, "Windows System Restore Point created.");
            }

            return status.nStatus switch
            {
                5 => (false, "Restore point skipped (requires Administrator privileges)."),
                1058 => (false, "Restore point skipped (System Protection is disabled on this drive)."),
                1260 => (false, "Restore point skipped (blocked by Windows policy)."),
                _ => (false, $"Restore point skipped (Windows status code {status.nStatus}).")
            };
        }
        catch (DllNotFoundException)
        {
            return (false, "Restore point skipped (System Restore API unavailable).");
        }
        catch (Exception ex)
        {
            return (false, $"Restore point skipped ({ex.Message}).");
        }
    }
}
