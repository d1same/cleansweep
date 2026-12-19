using System.Diagnostics;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;
using CleanSweep.Core.Scanning;
using Microsoft.Win32;

namespace CleanSweep.Core.Execution;

public sealed record ProcessExecutionResult(bool Started, int ExitCode, bool TimedOut, string Message);

public interface IUninstallProcessRunner
{
    Task<ProcessExecutionResult> RunAsync(ParsedCommand command, TimeSpan timeout, CancellationToken cancellationToken);
}

public sealed class WindowsProcessRunner : IUninstallProcessRunner
{
    public async Task<ProcessExecutionResult> RunAsync(ParsedCommand command, TimeSpan timeout, CancellationToken cancellationToken)
    {
        try
        {
            var resolvedExe = SystemBinaryResolver.ResolveTrustedPath(command.FileName);
            var safeWorkDir = Path.IsPathRooted(resolvedExe) && File.Exists(resolvedExe)
                ? Path.GetDirectoryName(resolvedExe) ?? Environment.SystemDirectory
                : Environment.SystemDirectory;

            var useArgList = command.ArgumentList is { Count: > 0 };
            var psi = new ProcessStartInfo
            {
                FileName = resolvedExe,
                WorkingDirectory = safeWorkDir,
                UseShellExecute = !command.IsQuiet && !useArgList,
                CreateNoWindow = command.IsQuiet
            };

            if (useArgList)
            {
                foreach (var arg in command.ArgumentList!)
                {
                    psi.ArgumentList.Add(arg);
                }
            }
            else
            {
                psi.Arguments = command.Arguments;
            }

            using var process = new Process { StartInfo = psi };

            if (!process.Start())
            {
                return new ProcessExecutionResult(false, -1, false, $"Failed to start '{command.FileName}'.");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);

            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                return new ProcessExecutionResult(true, process.ExitCode, false, $"Exited with code {process.ExitCode}.");
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return new ProcessExecutionResult(true, -1, true, "Uninstaller timed out.");
            }
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return new ProcessExecutionResult(false, ex.NativeErrorCode, false, ex.Message);
        }
        catch (Exception ex)
        {
            return new ProcessExecutionResult(false, -1, false, ex.Message);
        }
    }
}

/// <summary>
/// Sequentially uninstalls multiple selected applications, tracks progress, creates an optional
/// Windows System Restore Point, and runs one unified post-batch leftover scan against all
/// remaining installed applications so shared vendor files are never touched.
/// </summary>
public sealed class BatchUninstallEngine
{
    private readonly LeftoverScanner _leftoverScanner;
    private readonly IUninstallProcessRunner _processRunner;
    private readonly Func<string, (bool Created, string Message)> _restorePointFactory;

    public BatchUninstallEngine(
        LeftoverScanner? leftoverScanner = null,
        IUninstallProcessRunner? processRunner = null,
        Func<string, (bool Created, string Message)>? restorePointFactory = null)
    {
        _leftoverScanner = leftoverScanner ?? new LeftoverScanner();
        _processRunner = processRunner ?? new WindowsProcessRunner();
        _restorePointFactory = restorePointFactory ?? Win32Interop.CreateRestorePoint;
    }

    public async Task<BatchUninstallResult> ExecuteBatchAsync(
        IReadOnlyList<InstalledApp> selectedApps,
        IReadOnlyList<InstalledApp> fullInstalledCatalog,
        BatchUninstallOptions options,
        IProgress<BatchAppProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var restoreCreated = false;
        var restoreStatus = "Not requested.";

        if (options.DryRun)
        {
            restoreStatus = "Dry-Run mode: Restore point skipped (no system changes made).";
        }
        else if (options.CreateRestorePoint && selectedApps.Count > 0)
        {
            progress?.Report(new BatchAppProgress
            {
                App = selectedApps[0],
                Status = BatchItemStatus.CreatingRestorePoint,
                Message = "Creating Windows System Restore Point..."
            });

            var desc = selectedApps.Count == 1
                ? $"CleanSweep before removing {selectedApps[0].DisplayName}"
                : $"CleanSweep batch uninstall ({selectedApps.Count} apps)";
            (restoreCreated, restoreStatus) = await Task.Run(() => _restorePointFactory(desc), cancellationToken).ConfigureAwait(false);
        }

        var appResults = new List<BatchAppProgress>(selectedApps.Count);
        var removedAppIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Phase 1: Run each native uninstaller sequentially (prevents MSI mutex conflicts!)
        foreach (var app in selectedApps)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (options.DryRun)
            {
                var simulated = new BatchAppProgress
                {
                    App = app,
                    Status = BatchItemStatus.Completed,
                    Message = "Dry-Run: simulated uninstall (native uninstaller not launched).",
                    ExitCode = 0
                };
                appResults.Add(simulated);
                removedAppIds.Add(app.Id);
                progress?.Report(simulated);
                continue;
            }

            var stepResult = await UninstallSingleAppAsync(app, options, progress, cancellationToken).ConfigureAwait(false);
            appResults.Add(stepResult);

            if (stepResult.Status is BatchItemStatus.Completed or BatchItemStatus.ForceRemoved)
            {
                removedAppIds.Add(app.Id);
            }
        }

        // Phase 2: Recompute remaining installed apps (keep any Failed/Skipped apps protected!)
        var remainingInstalledApps = fullInstalledCatalog
            .Where(a => !removedAppIds.Contains(a.Id))
            .ToList();

        // Phase 3: Unified leftover scan across all successfully removed / force-removed apps
        var allLeftovers = new List<LeftoverItem>();
        var seenLeftoverIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var totalBlocked = 0;

        for (var i = 0; i < appResults.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var entry = appResults[i];
            if (entry.Status is not (BatchItemStatus.Completed or BatchItemStatus.ForceRemoved))
            {
                continue;
            }

            progress?.Report(entry with
            {
                Status = BatchItemStatus.ScanningLeftovers,
                Message = "Scanning for leftover files, folders, shortcuts, and registry entries..."
            });

            var report = await Task.Run(
                () => _leftoverScanner.Scan(entry.App, remainingInstalledApps, cancellationToken),
                cancellationToken).ConfigureAwait(false);

            var addedForApp = 0;
            foreach (var item in report.Items)
            {
                if (seenLeftoverIds.Add(item.Id))
                {
                    allLeftovers.Add(item);
                    addedForApp++;
                }
            }

            totalBlocked += report.BlockedBySafetyGuard;

            var updated = entry with
            {
                LeftoversFound = addedForApp,
                BlockedBySafetyGuard = report.BlockedBySafetyGuard
            };
            appResults[i] = updated;
            progress?.Report(updated);
        }

        return new BatchUninstallResult
        {
            AppResults = appResults,
            Leftovers = allLeftovers,
            TotalBlockedBySafetyGuard = totalBlocked,
            RestorePointCreated = restoreCreated,
            RestorePointStatus = restoreStatus,
            WasDryRun = options.DryRun
        };
    }

    private async Task<BatchAppProgress> UninstallSingleAppAsync(
        InstalledApp app,
        BatchUninstallOptions options,
        IProgress<BatchAppProgress>? progress,
        CancellationToken cancellationToken)
    {
        var cmd = UninstallCommandParser.BuildCommand(app, options.PreferQuietUninstall);
        if (cmd is null)
        {
            if (options.ForceRemoveIfUninstallerFails)
            {
                var forced = new BatchAppProgress
                {
                    App = app,
                    Status = BatchItemStatus.ForceRemoved,
                    Message = "No native uninstaller registered; queued for safe Force Removal."
                };
                progress?.Report(forced);
                return forced;
            }

            var failed = new BatchAppProgress
            {
                App = app,
                Status = BatchItemStatus.Failed,
                Message = "No uninstall command registered for this app."
            };
            progress?.Report(failed);
            return failed;
        }

        progress?.Report(new BatchAppProgress
        {
            App = app,
            Status = BatchItemStatus.Uninstalling,
            Message = cmd.IsQuiet
                ? "Running quiet uninstaller..."
                : "Running native uninstaller (follow any prompts)..."
        });

        var result = await _processRunner.RunAsync(cmd, options.PerAppTimeout, cancellationToken).ConfigureAwait(false);

        // Fallback to interactive uninstaller if quiet invocation failed to start or returned failure code
        var succeeded = IsSuccessfulExitCode(result);
        if (!succeeded && cmd.IsQuiet && options.FallbackToInteractiveIfQuietFails && app.InstallerType != InstallerType.Appx)
        {
            var interactiveCmd = UninstallCommandParser.BuildCommand(app, preferQuiet: false);
            if (interactiveCmd is not null)
            {
                progress?.Report(new BatchAppProgress
                {
                    App = app,
                    Status = BatchItemStatus.Uninstalling,
                    Message = "Quiet mode unsupported; switching to interactive uninstaller..."
                });

                result = await _processRunner.RunAsync(interactiveCmd, options.PerAppTimeout, cancellationToken).ConfigureAwait(false);
                succeeded = IsSuccessfulExitCode(result);
            }
        }

        if (succeeded)
        {
            // Brief settle wait so Inno/NSIS detached temp child uninstallers finish cleaning up
            progress?.Report(new BatchAppProgress
            {
                App = app,
                Status = BatchItemStatus.WaitingForCompletion,
                Message = "Waiting for uninstaller cleanup to finish..."
            });
            await WaitBrieflyForUninstallToSettleAsync(app, cancellationToken).ConfigureAwait(false);

            var done = new BatchAppProgress
            {
                App = app,
                Status = BatchItemStatus.Completed,
                ExitCode = result.ExitCode,
                Message = result.ExitCode == 3010
                    ? "Uninstalled (reboot recommended by installer)."
                    : "Native uninstaller completed."
            };
            progress?.Report(done);
            return done;
        }

        if (options.ForceRemoveIfUninstallerFails)
        {
            var forced = new BatchAppProgress
            {
                App = app,
                Status = BatchItemStatus.ForceRemoved,
                ExitCode = result.ExitCode,
                Message = $"Native uninstaller failed ({result.Message}); switched to safe Force Removal."
            };
            progress?.Report(forced);
            return forced;
        }

        var error = new BatchAppProgress
        {
            App = app,
            Status = BatchItemStatus.Failed,
            ExitCode = result.ExitCode,
            Message = result.TimedOut
                ? "Uninstaller timed out."
                : $"Uninstaller did not complete ({result.Message})."
        };
        progress?.Report(error);
        return error;
    }

    private static bool IsSuccessfulExitCode(ProcessExecutionResult result)
    {
        if (!result.Started || result.TimedOut)
        {
            return false;
        }

        // 0 = success, 3010 = ERROR_SUCCESS_REBOOT_REQUIRED, 1641 = ERROR_SUCCESS_REBOOT_INITIATED,
        // 1605 = ERROR_UNKNOWN_PRODUCT (already uninstalled)
        return result.ExitCode is 0 or 3010 or 1641 or 1605;
    }

    private static async Task WaitBrieflyForUninstallToSettleAsync(InstalledApp app, CancellationToken cancellationToken)
    {
        if (app.RegistryHive is null || string.IsNullOrWhiteSpace(app.RegistrySubKeyPath))
        {
            await Task.Delay(350, cancellationToken).ConfigureAwait(false);
            return;
        }

        // Poll up to ~2.5s until the Uninstall key disappears (handles Inno/NSIS temp-spawned child uninstallers)
        for (var i = 0; i < 10; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!UninstallKeyStillExists(app))
            {
                await Task.Delay(250, cancellationToken).ConfigureAwait(false);
                return;
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }
    }

    private static bool UninstallKeyStillExists(InstalledApp app)
    {
        try
        {
            if (app.RegistryHive is null || string.IsNullOrWhiteSpace(app.RegistrySubKeyPath))
            {
                return false;
            }

            var view = app.RegistrySubKeyPath.Contains("WOW6432Node", StringComparison.OrdinalIgnoreCase)
                ? RegistryView.Registry64
                : app.RegistryView;

            using var baseKey = RegistryKey.OpenBaseKey(app.RegistryHive.Value, view);
            using var subKey = baseKey.OpenSubKey(app.RegistrySubKeyPath, writable: false);
            return subKey is not null;
        }
        catch
        {
            return false;
        }
    }
}
