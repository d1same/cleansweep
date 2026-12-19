# CleanSweep Feature Map

## Flows & Screens
- **Installed Apps Catalog (`MainWindow` / `AppList`)**: Discovers Win32 64/32-bit HKLM/HKCU apps + Microsoft Store (Appx) apps; search (`Ctrl+F`), source filter pills (`All`, `Desktop`, `Store`), sorting, `Show System` guarded toggle, native icon extraction, multi-select checkboxes + Shift-range + `Space`/`Ctrl+A`/`Esc`, context menu (Open Folder, Copy Registry Path, Copy Uninstall Command, Deep Scan).
- **Batch Uninstall Progress (`BatchProgress`)**: Sequential execution of selected apps, optional Windows System Restore Point, Quiet → Interactive fallback, Force Removal option, live per-app status, Cancel support.
- **Unified Leftover Review (`LeftoverReview`)**: Combined post-batch leftover list grouped by app; `SAFE` (pre-checked) vs `REVIEW` (optional) confidence pills, `SafetyGuard` protected counter, search/bulk-select controls, Recycle Bin + `.reg` backup toggles.
- **Cleanup Summary (`CleanupComplete`)**: Reclaimed bytes summary, per-item log, optional `.reg` backup export before session wipe.
- **Zero-Footprint Exit (`ExitCleanupDialog`)**: Displays session footprint, optional `.reg` backup save, automatic temp session wipe on exit, and guarded opt-in single-EXE self-delete.
- **Dry-Run Simulation Mode (`--dry-run` or header pill)**: Simulates batch uninstall + runs real read-only leftover scan without modifying any apps, files, or registry keys.
