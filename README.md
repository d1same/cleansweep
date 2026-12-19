<p align="center">
  <img src="src/CleanSweep.App/Assets/cleansweep-logo.png" alt="CleanSweep Logo" width="112" />
</p>

<h1 align="center">CleanSweep</h1>

<p align="center">
  Zero-footprint native Windows 10/11 batch uninstaller with multi-layer SafetyGuard leftover cleanup.
</p>

## Key Features
- **Multi-Select Batch Uninstall**: Checkbox, `Shift+Click` range select, `Ctrl+A`, `Space`, and sequential execution (prevents MSI concurrent-installer conflicts) with automatic Quiet → Interactive fallback.
- **Unified Leftover Review**: Scans remaining install folders, `%LocalAppData%`, `%AppData%`, `%ProgramData%`, broken Desktop/Start Menu `.lnk` shortcuts, Startup `Run`/`RunOnce` values, orphaned `Uninstall` keys, and `HKCU`/`HKLM\Software` app subkeys.
- **Multi-Layer SafetyGuard**:
  - Immutable denylist for Windows OS roots (`C:\Windows`, `Program Files`, `ProgramData`, `Package Cache`, `WindowsApps`, user shell folders, symlinks/junctions) and critical Registry hives (`SYSTEM`, `SAM`, `SECURITY`, `Microsoft\Windows`, `Classes`, `Policies`, `Run` key itself).
  - Cross-app collision check against every other still-installed application so shared vendor folders and registry roots are never touched.
  - Confidence tiers: **SAFE** (pre-checked) vs **REVIEW** (unchecked by default).
- **Reversible Safety Nets**: Optional Windows System Restore Point before batch uninstall, Recycle Bin deletion by default (`SHFileOperationW`), automatic UTF-16 `.reg` backup before registry removal, and **Dry-Run Mode** (`--dry-run` or toolbar toggle).
- **Zero-Footprint Self-Cleanup**: Writes 0 keys to Registry and 0 files to `%AppData%`. Transient `.reg` backups live strictly in a user-ACL-restricted `%TEMP%\CleanSweep_Session_*` folder and auto-wipe on exit (with optional export or guarded single-EXE self-delete).

## Build & Verify
```powershell
# Portable single-file EXE (requires .NET 10 Desktop Runtime)
.\scripts\verify.ps1 -PublishPortable

# Self-contained portable EXE (runs on any Windows 10/11 x64 PC)
.\scripts\verify.ps1 -PublishPortable -SelfContained
```
Portable single-file executable output: `publish\portable\CleanSweep.exe`

## Build Windows Installer (Inno Setup 6)
```powershell
.\scripts\verify.ps1 -PublishPortable -SelfContained
iscc installer\CleanSweep.iss
```
Installer assets ([cleansweep.ico](src/CleanSweep.App/Assets/cleansweep.ico), [wizard-banner.bmp](installer/wizard-banner.bmp), [wizard-small.bmp](installer/wizard-small.bmp)) are pre-wired in [installer/CleanSweep.iss](installer/CleanSweep.iss).
