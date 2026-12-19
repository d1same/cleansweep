using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CleanSweep.Core.Discovery;
using CleanSweep.Core.Models;

namespace CleanSweep.App.Services;

/// <summary>
/// Extracts crisp Win32 EXE/ICO/DLL icons via Shell32/User32 P/Invoke and loads Store PNG logos,
/// caching frozen WPF ImageSources in memory (zero disk cache!).
/// </summary>
public static class IconExtractor
{
    private static readonly ConcurrentDictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint ExtractIconExW(
        string lpszFile,
        int nIconIndex,
        IntPtr[]? phiconLarge,
        IntPtr[]? phiconSmall,
        uint nIcons);

    [DllImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static ImageSource? TryGetIcon(InstalledApp app)
    {
        var candidate = !string.IsNullOrWhiteSpace(app.DisplayIcon)
            ? app.DisplayIcon
            : app.ExecutablePathHint;

        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        return Cache.GetOrAdd(candidate, ExtractInternal);
    }

    public static void ClearCache() => Cache.Clear();

    private static ImageSource? ExtractInternal(string rawIconSpec)
    {
        try
        {
            var (path, iconIndex) = ParseIconPathAndIndex(rawIconSpec);
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                return null;
            }

            var ext = Path.GetExtension(path);
            if (ext.Equals(".png", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase)
                || ext.Equals(".ico", StringComparison.OrdinalIgnoreCase))
            {
                var bitmap = new BitmapImage();
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.DecodePixelWidth = 32;
                bitmap.UriSource = new Uri(path, UriKind.Absolute);
                bitmap.EndInit();
                bitmap.Freeze();
                return bitmap;
            }

            var large = new IntPtr[1];
            var extracted = ExtractIconExW(path, iconIndex, large, null, 1);
            if (extracted == 0 || large[0] == IntPtr.Zero)
            {
                // Fallback to index 0
                extracted = ExtractIconExW(path, 0, large, null, 1);
            }

            if (extracted > 0 && large[0] != IntPtr.Zero)
            {
                try
                {
                    var img = Imaging.CreateBitmapSourceFromHIcon(
                        large[0],
                        Int32Rect.Empty,
                        BitmapSizeOptions.FromWidthAndHeight(32, 32));
                    img.Freeze();
                    return img;
                }
                finally
                {
                    DestroyIcon(large[0]);
                }
            }
        }
        catch
        {
            // Fallback monogram badge will be shown cleanly.
        }

        return null;
    }

    private static (string Path, int Index) ParseIconPathAndIndex(string raw)
    {
        var index = 0;
        var s = raw.Trim();

        if (!s.StartsWith('"'))
        {
            var lastComma = s.LastIndexOf(',');
            if (lastComma > 0 && int.TryParse(s[(lastComma + 1)..].Trim(), out var parsedIdx))
            {
                index = parsedIdx;
                s = s[..lastComma];
            }
        }
        else
        {
            var closeQuote = s.IndexOf('"', 1);
            if (closeQuote > 1)
            {
                var tail = s[(closeQuote + 1)..].Trim();
                if (tail.StartsWith(',') && int.TryParse(tail[1..].Trim(), out var parsedIdx))
                {
                    index = parsedIdx;
                }

                s = s[1..closeQuote];
            }
        }

        return (Win32AppScanner.CleanIconPath(s), index);
    }
}
