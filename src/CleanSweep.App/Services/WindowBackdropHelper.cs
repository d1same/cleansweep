using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace CleanSweep.App.Services;

/// <summary>
/// Configures native Windows 11 dark/light title bar chrome via DWM APIs.
/// </summary>
public static class WindowBackdropHelper
{
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwcpRound = 2;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void ApplyChrome(Window window, bool isDark)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).EnsureHandle();
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            var darkVal = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref darkVal, sizeof(int));

            var cornerVal = DwmwcpRound;
            _ = DwmSetWindowAttribute(hwnd, DwmwaWindowCornerPreference, ref cornerVal, sizeof(int));
        }
        catch
        {
            // Gracefully ignore on older Windows builds.
        }
    }
}
