# CleanSweep — Zero-Footprint Windows Uninstaller

Portable Windows 10/11 desktop uninstaller built with native `.NET 10 WPF` (zero WebView/browser cache). Select multiple apps, uninstall them sequentially, review grouped leftovers with safety ratings, and exit with zero trace left on disk or in the Windows Registry.

## Key Features
- **Multi-Select Batch Uninstall**: Checkbox, Shift+Click range select, `Ctrl+A`, `Space`, and sequential execution (prevents MSI concurrent-installer conflicts) with automatic Quiet → Interactive fallback.
- **Unified Leftover Review**: Scans remaining install folders, `%LocalAppData%`, `%AppData%`, `%ProgramData%`, broken Desktop/Start Menu `.lnk` shortcuts, Startup `Run`/`RunOnce` values, orphaned `Uninstall` keys, and `HKCU`/`HKLM\Software` app subkeys.
- **Multi-Layer SafetyGuard**:
  - Immutable denylist for Windows OS roots (`C:\Windows`, `Program Files`, `ProgramData`, `Package Cache`, `WindowsApps`, user shell folders, symlinks/junctions) and critical Registry hives (`SYSTEM`, `SAM`, `SECURITY`, `Microsoft\Windows`, `Classes`, `Policies`, `Run` key itself).
  - Cross-app collision check against every other still-installed application so shared vendor folders and registry roots are never touched.
  - Confidence tiers: **SAFE** (pre-checked) vs **REVIEW** (unchecked by default).
- **Reversible Safety Nets**: Optional Windows System Restore Point before batch uninstall, Recycle Bin deletion by default (`SHFileOperationW`), automatic UTF-16 `.reg` backup before registry removal, and **Dry-Run Mode** (`--dry-run` or header toggle).
- **Zero-Footprint Self-Cleanup**: Writes 0 keys to Registry and 0 files to `%AppData%`. Transient `.reg` backups live strictly in `%TEMP%\CleanSweep_Session_*` and auto-wipe on exit (with optional export or single-EXE self-delete).

## Build & Verify
```powershell
.\scripts\verify.ps1 -PublishPortable
```
Portable single-file executable output: `publish\portable\CleanSweep.exe`
