using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using CleanSweep.App.Services;
using CleanSweep.Core.Discovery;
using CleanSweep.Core.Execution;
using CleanSweep.Core.Models;
using CleanSweep.Core.Native;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Scanning;

namespace CleanSweep.App.ViewModels;

public enum ActiveScreen
{
    AppList,
    BatchProgress,
    LeftoverReview,
    CleanupComplete
}

public enum SourceFilterMode
{
    All,
    DesktopOnly,
    StoreOnly
}

public enum SortOption
{
    NameAsc,
    SizeDesc,
    DateDesc,
    PublisherAsc
}

public sealed class MainViewModel : ObservableObject
{
    private readonly AppCatalogService _catalogService;
    private readonly SafetyGuard _safetyGuard;
    private readonly LeftoverScanner _leftoverScanner;
    private readonly BatchUninstallEngine _batchEngine;
    private readonly LeftoverCleaner _leftoverCleaner;
    private readonly SelfCleanupService _selfCleanup;
    private readonly Dispatcher _dispatcher;

    private List<AppItemViewModel> _allApps = [];
    private List<InstalledApp> _allModelsSnapshot = [];
    private List<InstalledApp> _remainingAfterBatch = [];
    private Dictionary<string, InstalledApp> _batchAppLookup = new(StringComparer.OrdinalIgnoreCase);
    private List<LeftoverItemViewModel> _allLeftovers = [];
    private CancellationTokenSource? _activeOperationCts;

    private ActiveScreen _currentScreen = ActiveScreen.AppList;
    private bool _isLoading;
    private string _statusMessage = "Loading installed applications...";
    private string _searchQuery = string.Empty;
    private SourceFilterMode _sourceFilter = SourceFilterMode.All;
    private SortOption _sortOption = SortOption.NameAsc;
    private bool _sortDescending;
    private bool _showSystemComponents;
    private bool _isDryRunMode;
    private bool _isDarkTheme = true;
    private bool _createRestorePoint = true;
    private bool _preferQuietUninstall = true;
    private bool _forceRemoveIfFailed;
    private bool _useRecycleBin = true;
    private bool _backupRegistryBeforeDelete = true;
    private string _leftoverSearchQuery = string.Empty;
    private string _batchBannerMessage = string.Empty;
    private string _restorePointBanner = string.Empty;
    private int _blockedBySafetyGuardCount;
    private double _batchProgressPercent;
    private bool _isCleaningLeftovers;
    private CleanupSummary? _lastCleanupSummary;

    public MainViewModel(SelfCleanupService selfCleanup, Dispatcher dispatcher)
    {
        _selfCleanup = selfCleanup;
        _dispatcher = dispatcher;
        _catalogService = new AppCatalogService();
        _safetyGuard = new SafetyGuard();
        _leftoverScanner = new LeftoverScanner(_safetyGuard);
        _batchEngine = new BatchUninstallEngine(_leftoverScanner);
        _leftoverCleaner = new LeftoverCleaner(_safetyGuard, _selfCleanup);

        IsElevated = ElevationService.IsElevated();

        RefreshCommand = new AsyncRelayCommand(LoadAppsAsync);
        StartBatchUninstallCommand = new AsyncRelayCommand(StartBatchUninstallAsync, () => SelectedAppCount > 0 && !IsLoading);
        DeepScanSelectedCommand = new AsyncRelayCommand(DeepScanSelectedOnlyAsync, () => SelectedAppCount > 0 && !IsLoading);
        ClearSelectionCommand = new RelayCommand(ClearAppSelection, () => SelectedAppCount > 0);
        SelectAllVisibleCommand = new RelayCommand(SelectAllVisible);
        CancelOperationCommand = new RelayCommand(CancelActiveOperation);
        SelectSafeLeftoversCommand = new RelayCommand(() => SetLeftoverSelection(i => i.IsSafe));
        SelectAllLeftoversCommand = new RelayCommand(() => SetLeftoverSelection(_ => true));
        DeselectAllLeftoversCommand = new RelayCommand(() => SetLeftoverSelection(_ => false));
        ExecuteCleanupCommand = new AsyncRelayCommand(ExecuteCleanupAsync, () => SelectedLeftoverCount > 0 && !IsCleaningLeftovers);
        ReturnToAppsCommand = new AsyncRelayCommand(ReturnToAppsAsync);
        ToggleDryRunCommand = new RelayCommand(() => IsDryRunMode = !IsDryRunMode);
        SortByColumnCommand = new RelayCommand(p => SortByColumn(p?.ToString() ?? "Name"));
    }

    public event Action<bool>? ThemeChanged;
    public event Func<string, string, bool>? ConfirmActionRequested;
    public event Func<bool>? ElevationPromptRequested;

    public ObservableCollection<AppItemViewModel> FilteredApps { get; } = [];
    public ObservableCollection<BatchQueueItemViewModel> BatchQueue { get; } = [];
    public ObservableCollection<LeftoverGroupViewModel> LeftoverGroups { get; } = [];
    public ObservableCollection<CleanupItemResult> CleanupResults { get; } = [];

    public SelfCleanupService SelfCleanup => _selfCleanup;
    public bool IsElevated { get; }
    public string ElevationLabel => IsElevated ? "Admin" : "Elevate";
    public string DryRunBadgeText => IsDryRunMode ? "Dry-Run: On" : "Dry-Run";

    public string NameHeader => FormatSortHeader("Name", SortOption.NameAsc);
    public string PublisherHeader => FormatSortHeader("Publisher", SortOption.PublisherAsc);
    public string InstalledHeader => FormatSortHeader("Installed", SortOption.DateDesc);
    public string SizeHeader => FormatSortHeader("Size", SortOption.SizeDesc);

    private string FormatSortHeader(string label, SortOption target)
    {
        if (_sortOption != target)
        {
            return label;
        }

        var arrow = _sortDescending ? " ↓" : " ↑";
        return label + arrow;
    }

    public void SortByColumn(string column)
    {
        var target = column switch
        {
            "Publisher" => SortOption.PublisherAsc,
            "Date" => SortOption.DateDesc,
            "Size" => SortOption.SizeDesc,
            _ => SortOption.NameAsc
        };

        if (_sortOption == target)
        {
            _sortDescending = !_sortDescending;
        }
        else
        {
            _sortOption = target;
            _sortDescending = target is SortOption.SizeDesc or SortOption.DateDesc;
        }

        OnPropertyChanged(nameof(NameHeader));
        OnPropertyChanged(nameof(PublisherHeader));
        OnPropertyChanged(nameof(InstalledHeader));
        OnPropertyChanged(nameof(SizeHeader));
        ApplyAppFilter();
    }

    public ActiveScreen CurrentScreen
    {
        get => _currentScreen;
        set
        {
            if (SetProperty(ref _currentScreen, value))
            {
                OnPropertyChanged(nameof(IsAppListVisible));
                OnPropertyChanged(nameof(IsBatchProgressVisible));
                OnPropertyChanged(nameof(IsLeftoverReviewVisible));
                OnPropertyChanged(nameof(IsCleanupCompleteVisible));
            }
        }
    }

    public bool IsAppListVisible => CurrentScreen == ActiveScreen.AppList;
    public bool IsBatchProgressVisible => CurrentScreen == ActiveScreen.BatchProgress;
    public bool IsLeftoverReviewVisible => CurrentScreen == ActiveScreen.LeftoverReview;
    public bool IsCleanupCompleteVisible => CurrentScreen == ActiveScreen.CleanupComplete;

    public bool IsLoading
    {
        get => _isLoading;
        set
        {
            if (SetProperty(ref _isLoading, value))
            {
                StartBatchUninstallCommand.RaiseCanExecuteChanged();
                DeepScanSelectedCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
            {
                ApplyAppFilter();
                OnPropertyChanged(nameof(HasSearchQuery));
            }
        }
    }

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(_searchQuery);

    public SourceFilterMode SourceFilter
    {
        get => _sourceFilter;
        set
        {
            if (SetProperty(ref _sourceFilter, value))
            {
                ApplyAppFilter();
                OnPropertyChanged(nameof(IsFilterAll));
                OnPropertyChanged(nameof(IsFilterDesktop));
                OnPropertyChanged(nameof(IsFilterStore));
            }
        }
    }

    public bool IsFilterAll
    {
        get => _sourceFilter == SourceFilterMode.All;
        set { if (value) SourceFilter = SourceFilterMode.All; }
    }

    public bool IsFilterDesktop
    {
        get => _sourceFilter == SourceFilterMode.DesktopOnly;
        set { if (value) SourceFilter = SourceFilterMode.DesktopOnly; }
    }

    public bool IsFilterStore
    {
        get => _sourceFilter == SourceFilterMode.StoreOnly;
        set { if (value) SourceFilter = SourceFilterMode.StoreOnly; }
    }

    public SortOption SortOption
    {
        get => _sortOption;
        set
        {
            if (SetProperty(ref _sortOption, value))
            {
                OnPropertyChanged(nameof(SortOptionIndex));
                ApplyAppFilter();
            }
        }
    }

    public int SortOptionIndex
    {
        get => (int)_sortOption;
        set
        {
            if (Enum.IsDefined(typeof(SortOption), value))
            {
                SortOption = (SortOption)value;
            }
        }
    }

    public bool ShowSystemComponents
    {
        get => _showSystemComponents;
        set
        {
            if (SetProperty(ref _showSystemComponents, value))
            {
                ApplyAppFilter();
            }
        }
    }

    public bool IsDryRunMode
    {
        get => _isDryRunMode;
        set
        {
            if (SetProperty(ref _isDryRunMode, value))
            {
                OnPropertyChanged(nameof(DryRunBadgeText));
                OnPropertyChanged(nameof(PrimaryUninstallCta));
                OnPropertyChanged(nameof(CleanLeftoversCta));
            }
        }
    }

    public bool IsDarkTheme
    {
        get => _isDarkTheme;
        set
        {
            if (SetProperty(ref _isDarkTheme, value))
            {
                OnPropertyChanged(nameof(ThemeButtonLabel));
                ThemeChanged?.Invoke(value);
            }
        }
    }

    public string ThemeButtonLabel => IsDarkTheme ? "Light" : "Dark";

    public bool CreateRestorePoint
    {
        get => _createRestorePoint;
        set => SetProperty(ref _createRestorePoint, value);
    }

    public bool PreferQuietUninstall
    {
        get => _preferQuietUninstall;
        set => SetProperty(ref _preferQuietUninstall, value);
    }

    public bool ForceRemoveIfFailed
    {
        get => _forceRemoveIfFailed;
        set => SetProperty(ref _forceRemoveIfFailed, value);
    }

    public bool UseRecycleBin
    {
        get => _useRecycleBin;
        set => SetProperty(ref _useRecycleBin, value);
    }

    public bool BackupRegistryBeforeDelete
    {
        get => _backupRegistryBeforeDelete;
        set => SetProperty(ref _backupRegistryBeforeDelete, value);
    }

    public string LeftoverSearchQuery
    {
        get => _leftoverSearchQuery;
        set
        {
            if (SetProperty(ref _leftoverSearchQuery, value))
            {
                RebuildLeftoverGroups();
            }
        }
    }

    public string BatchBannerMessage
    {
        get => _batchBannerMessage;
        set => SetProperty(ref _batchBannerMessage, value);
    }

    public string RestorePointBanner
    {
        get => _restorePointBanner;
        set => SetProperty(ref _restorePointBanner, value);
    }

    public int BlockedBySafetyGuardCount
    {
        get => _blockedBySafetyGuardCount;
        set => SetProperty(ref _blockedBySafetyGuardCount, value);
    }

    public double BatchProgressPercent
    {
        get => _batchProgressPercent;
        set => SetProperty(ref _batchProgressPercent, value);
    }

    public bool IsCleaningLeftovers
    {
        get => _isCleaningLeftovers;
        set
        {
            if (SetProperty(ref _isCleaningLeftovers, value))
            {
                ExecuteCleanupCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public CleanupSummary? LastCleanupSummary
    {
        get => _lastCleanupSummary;
        set
        {
            if (SetProperty(ref _lastCleanupSummary, value))
            {
                OnPropertyChanged(nameof(HasRegistryBackup));
                OnPropertyChanged(nameof(CleanupHeadline));
                OnPropertyChanged(nameof(CleanupSubheadline));
            }
        }
    }

    // Aggregate counters
    public int TotalAppsCount => _allApps.Count(a => ShowSystemComponents || !a.IsProtectedSystemApp);
    public int VisibleAppsCount => FilteredApps.Count;
    public int SelectedAppCount => _allApps.Count(a => a.IsSelected);
    public long SelectedAppBytes => _allApps.Where(a => a.IsSelected).Sum(a => a.Model.EstimatedSizeBytes);
    public string SelectedSummaryText =>
        SelectedAppCount == 0
            ? "Select one or more apps to uninstall in a batch"
            : $"{SelectedAppCount} {(SelectedAppCount == 1 ? "app" : "apps")} selected"
              + (SelectedAppBytes > 0 ? $"  •  Est. {ByteFormatter.Format(SelectedAppBytes)}" : string.Empty);

    public string PrimaryUninstallCta =>
        IsDryRunMode
            ? $"Simulate Uninstall ({SelectedAppCount})"
            : $"Uninstall Selected ({SelectedAppCount})";

    public int TotalLeftoverCount => _allLeftovers.Count;
    public int SafeLeftoverCount => _allLeftovers.Count(l => l.IsSafe);
    public int ReviewLeftoverCount => _allLeftovers.Count(l => l.IsReview);
    public int SelectedLeftoverCount => _allLeftovers.Count(l => l.IsSelected);
    public string SelectedLeftoverSizeDisplay => ByteFormatter.Format(_allLeftovers.Where(l => l.IsSelected).Sum(l => l.SizeBytes));
    public bool HasLeftovers => _allLeftovers.Count > 0;
    public bool HasNoLeftovers => _allLeftovers.Count == 0;
    public string CleanLeftoversCta =>
        IsDryRunMode
            ? $"Simulate Clean ({SelectedLeftoverCount})"
            : $"Clean Selected Leftovers ({SelectedLeftoverCount})";

    public bool HasRegistryBackup => !string.IsNullOrWhiteSpace(LastCleanupSummary?.RegistryBackupFilePath)
        && File.Exists(LastCleanupSummary.RegistryBackupFilePath);

    public string CleanupHeadline => LastCleanupSummary is null
        ? string.Empty
        : LastCleanupSummary.WasDryRun
            ? $"Dry-Run Complete — {LastCleanupSummary.SucceededCount} items verified"
            : $"Cleanup Complete — {LastCleanupSummary.SucceededCount} items cleaned";

    public string CleanupSubheadline => LastCleanupSummary is null
        ? string.Empty
        : LastCleanupSummary.WasDryRun
            ? $"Zero files or registry keys were modified. Estimated space reclaimable: {ByteFormatter.Format(LastCleanupSummary.BytesReclaimed)}."
            : $"Reclaimed {ByteFormatter.Format(LastCleanupSummary.BytesReclaimed)}"
              + (LastCleanupSummary.FailedCount > 0 ? $" • {LastCleanupSummary.FailedCount} skipped/locked" : " • 0 errors")
              + " • Session temp files will auto-wipe on exit.";

    // Commands
    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand StartBatchUninstallCommand { get; }
    public AsyncRelayCommand DeepScanSelectedCommand { get; }
    public RelayCommand ClearSelectionCommand { get; }
    public RelayCommand SelectAllVisibleCommand { get; }
    public RelayCommand CancelOperationCommand { get; }
    public RelayCommand SelectSafeLeftoversCommand { get; }
    public RelayCommand SelectAllLeftoversCommand { get; }
    public RelayCommand DeselectAllLeftoversCommand { get; }
    public AsyncRelayCommand ExecuteCleanupCommand { get; }
    public AsyncRelayCommand ReturnToAppsCommand { get; }
    public RelayCommand ToggleDryRunCommand { get; }
    public RelayCommand SortByColumnCommand { get; }

    public async Task LoadAppsAsync()
    {
        IsLoading = true;
        StatusMessage = "Scanning Windows Registry & Microsoft Store applications...";

        try
        {
            var models = await _catalogService.LoadInstalledAppsAsync(includeMicrosoftStore: true);
            _allModelsSnapshot = models.ToList();

            var previouslySelected = _allApps.Where(a => a.IsSelected).Select(a => a.Model.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            _allApps = models.Select(m =>
            {
                var vm = new AppItemViewModel(m, OnAppSelectionChanged);
                if (previouslySelected.Contains(m.Id))
                {
                    vm.IsSelected = true;
                }

                return vm;
            }).ToList();

            ApplyAppFilter();
            UpdateSelectionStats();

            var desktopCount = models.Count(m => m.Source != AppSource.MicrosoftStore && !m.IsProtectedSystemApp);
            var storeCount = models.Count(m => m.Source == AppSource.MicrosoftStore && !m.IsProtectedSystemApp);
            StatusMessage = $"{desktopCount} desktop · {storeCount} Store · Zero registry/AppData footprint";

            // Lazy-load icons on background thread without blocking initial paint
            _ = LoadIconsInBackgroundAsync(_allApps);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error loading applications: {ex.Message}";
        }
        finally
        {
            IsLoading = false;
        }
    }

    private async Task LoadIconsInBackgroundAsync(IReadOnlyList<AppItemViewModel> items)
    {
        await Task.Run(() =>
        {
            foreach (var item in items)
            {
                var icon = IconExtractor.TryGetIcon(item.Model);
                if (icon is not null)
                {
                    _dispatcher.BeginInvoke(() => item.Icon = icon, DispatcherPriority.Background);
                }
            }
        });
    }

    private void ApplyAppFilter()
    {
        IEnumerable<AppItemViewModel> query = _allApps;

        if (!ShowSystemComponents)
        {
            query = query.Where(a => !a.IsProtectedSystemApp);
        }

        query = SourceFilter switch
        {
            SourceFilterMode.DesktopOnly => query.Where(a => !a.IsStoreApp),
            SourceFilterMode.StoreOnly => query.Where(a => a.IsStoreApp),
            _ => query
        };

        if (!string.IsNullOrWhiteSpace(SearchQuery))
        {
            var term = SearchQuery.Trim();
            query = query.Where(a =>
                a.DisplayName.Contains(term, StringComparison.OrdinalIgnoreCase)
                || a.Publisher.Contains(term, StringComparison.OrdinalIgnoreCase)
                || a.Version.Contains(term, StringComparison.OrdinalIgnoreCase)
                || a.InstallLocation.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        query = (_sortOption, _sortDescending) switch
        {
            (SortOption.SizeDesc, true) => query.OrderByDescending(a => a.Model.EstimatedSizeBytes).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.SizeDesc, false) => query.OrderBy(a => a.Model.EstimatedSizeBytes).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.DateDesc, true) => query.OrderByDescending(a => a.Model.InstallDate ?? DateTime.MinValue).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.DateDesc, false) => query.OrderBy(a => a.Model.InstallDate ?? DateTime.MaxValue).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.PublisherAsc, true) => query.OrderByDescending(a => a.Publisher, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.PublisherAsc, false) => query.OrderBy(a => a.Publisher, StringComparer.OrdinalIgnoreCase).ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            (SortOption.NameAsc, true) => query.OrderByDescending(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            _ => query.OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
        };

        FilteredApps.Clear();
        foreach (var item in query)
        {
            FilteredApps.Add(item);
        }

        OnPropertyChanged(nameof(TotalAppsCount));
        OnPropertyChanged(nameof(VisibleAppsCount));
    }

    private void OnAppSelectionChanged(AppItemViewModel _)
    {
        UpdateSelectionStats();
    }

    private void UpdateSelectionStats()
    {
        OnPropertyChanged(nameof(SelectedAppCount));
        OnPropertyChanged(nameof(SelectedAppBytes));
        OnPropertyChanged(nameof(SelectedSummaryText));
        OnPropertyChanged(nameof(PrimaryUninstallCta));
        StartBatchUninstallCommand.RaiseCanExecuteChanged();
        DeepScanSelectedCommand.RaiseCanExecuteChanged();
        ClearSelectionCommand.RaiseCanExecuteChanged();
    }

    private void ClearAppSelection()
    {
        foreach (var app in _allApps)
        {
            app.IsSelected = false;
        }

        UpdateSelectionStats();
    }

    private void SelectAllVisible()
    {
        var allSelected = FilteredApps.Count > 0 && FilteredApps.All(a => a.IsSelected);
        foreach (var app in FilteredApps)
        {
            app.IsSelected = !allSelected;
        }

        UpdateSelectionStats();
    }

    public void SelectRange(int startIndex, int endIndex, bool selectState)
    {
        if (FilteredApps.Count == 0)
        {
            return;
        }

        var lo = Math.Clamp(Math.Min(startIndex, endIndex), 0, FilteredApps.Count - 1);
        var hi = Math.Clamp(Math.Max(startIndex, endIndex), 0, FilteredApps.Count - 1);
        for (var i = lo; i <= hi; i++)
        {
            FilteredApps[i].IsSelected = selectState;
        }

        UpdateSelectionStats();
    }

    private async Task StartBatchUninstallAsync()
    {
        var selected = _allApps.Where(a => a.IsSelected).Select(a => a.Model).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        // Guard: if any selected app needs Admin privileges and we're not elevated (and not in Dry-Run), prompt cleanly
        if (!IsDryRunMode && !IsElevated && selected.Any(a => a.RequiresElevation))
        {
            var shouldElevate = ElevationPromptRequested?.Invoke() ?? false;
            if (shouldElevate && ElevationService.TryRelaunchElevated())
            {
                Application.Current.Shutdown();
                return;
            }
        }

        var namesPreview = string.Join("\n• ", selected.Take(8).Select(a => a.DisplayName));
        if (selected.Count > 8)
        {
            namesPreview += $"\n• ...and {selected.Count - 8} more";
        }

        var title = IsDryRunMode
            ? $"Simulate Batch Uninstall ({selected.Count} apps)"
            : $"Confirm Batch Uninstall ({selected.Count} apps)";
        var body = IsDryRunMode
            ? $"Dry-Run Mode is ON. CleanSweep will simulate uninstalling and scan for leftovers WITHOUT modifying your system:\n\n• {namesPreview}"
            : $"CleanSweep will run the native uninstaller for each selected app sequentially, then scan for leftovers for your review:\n\n• {namesPreview}";

        if (ConfirmActionRequested is not null && !ConfirmActionRequested(title, body))
        {
            return;
        }

        BatchQueue.Clear();
        foreach (var app in selected)
        {
            BatchQueue.Add(new BatchQueueItemViewModel(app));
        }

        _batchAppLookup = selected.ToDictionary(a => a.Id, StringComparer.OrdinalIgnoreCase);
        BatchProgressPercent = 0;
        RestorePointBanner = CreateRestorePoint && !IsDryRunMode
            ? "Preparing Windows System Restore Point..."
            : "Dry-Run / Restore point disabled.";
        BatchBannerMessage = IsDryRunMode
            ? $"Simulating batch uninstall & deep scan for {selected.Count} app(s)..."
            : $"Uninstalling {selected.Count} app(s) sequentially...";

        CurrentScreen = ActiveScreen.BatchProgress;
        _activeOperationCts?.Dispose();
        _activeOperationCts = new CancellationTokenSource();

        var completedUnits = 0;
        var totalUnits = Math.Max(1, selected.Count * 2);

        var progress = new Progress<BatchAppProgress>(update =>
        {
            var row = BatchQueue.FirstOrDefault(q => q.App.Id == update.App.Id);
            if (row is not null)
            {
                row.Status = update.Status;
                row.Message = update.Message;
                row.LeftoversFound = update.LeftoversFound;
                row.BlockedCount = update.BlockedBySafetyGuard;
            }

            if (update.Status is BatchItemStatus.Completed or BatchItemStatus.ForceRemoved or BatchItemStatus.Failed or BatchItemStatus.Skipped)
            {
                completedUnits = Math.Min(totalUnits, completedUnits + 1);
                BatchProgressPercent = (double)completedUnits / totalUnits * 100.0;
            }
        });

        try
        {
            var options = new BatchUninstallOptions
            {
                PreferQuietUninstall = PreferQuietUninstall,
                FallbackToInteractiveIfQuietFails = true,
                CreateRestorePoint = CreateRestorePoint,
                DryRun = IsDryRunMode,
                ForceRemoveIfUninstallerFails = ForceRemoveIfFailed
            };

            var batchResult = await _batchEngine.ExecuteBatchAsync(
                selected,
                _allModelsSnapshot,
                options,
                progress,
                _activeOperationCts.Token);

            BatchProgressPercent = 100;
            RestorePointBanner = batchResult.RestorePointStatus;
            BlockedBySafetyGuardCount = batchResult.TotalBlockedBySafetyGuard;

            var removedIds = batchResult.AppResults
                .Where(r => r.Status is BatchItemStatus.Completed or BatchItemStatus.ForceRemoved)
                .Select(r => r.App.Id)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            _remainingAfterBatch = _allModelsSnapshot
                .Where(a => !removedIds.Contains(a.Id))
                .ToList();

            PopulateLeftoverReview(batchResult.Leftovers);
            CurrentScreen = ActiveScreen.LeftoverReview;
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Batch uninstall cancelled.";
            CurrentScreen = ActiveScreen.AppList;
        }
        catch (Exception ex)
        {
            StatusMessage = $"Batch uninstall error: {ex.Message}";
            CurrentScreen = ActiveScreen.AppList;
        }
    }

    private async Task DeepScanSelectedOnlyAsync()
    {
        var selected = _allApps.Where(a => a.IsSelected).Select(a => a.Model).ToList();
        if (selected.Count == 0)
        {
            return;
        }

        _batchAppLookup = selected.ToDictionary(a => a.Id, StringComparer.OrdinalIgnoreCase);
        var selectedIds = selected.Select(a => a.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        _remainingAfterBatch = _allModelsSnapshot.Where(a => !selectedIds.Contains(a.Id)).ToList();

        BatchQueue.Clear();
        foreach (var app in selected)
        {
            BatchQueue.Add(new BatchQueueItemViewModel(app)
            {
                Status = BatchItemStatus.ScanningLeftovers,
                Message = "Inspecting files, shortcuts, startup & registry entries..."
            });
        }

        BatchBannerMessage = $"Deep-scanning {selected.Count} selected app(s) (no uninstaller executed)...";
        RestorePointBanner = "Scan-only preview — nothing has been modified.";
        BatchProgressPercent = 25;
        CurrentScreen = ActiveScreen.BatchProgress;

        _activeOperationCts?.Dispose();
        _activeOperationCts = new CancellationTokenSource();

        try
        {
            var allFound = new List<LeftoverItem>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var blocked = 0;

            for (var i = 0; i < selected.Count; i++)
            {
                var app = selected[i];
                var report = await Task.Run(
                    () => _leftoverScanner.Scan(app, _remainingAfterBatch, _activeOperationCts.Token),
                    _activeOperationCts.Token);

                foreach (var item in report.Items)
                {
                    if (seen.Add(item.Id))
                    {
                        allFound.Add(item);
                    }
                }

                blocked += report.BlockedBySafetyGuard;
                BatchProgressPercent = (double)(i + 1) / selected.Count * 100.0;
            }

            BlockedBySafetyGuardCount = blocked;
            PopulateLeftoverReview(allFound);
            CurrentScreen = ActiveScreen.LeftoverReview;
        }
        catch (OperationCanceledException)
        {
            CurrentScreen = ActiveScreen.AppList;
        }
    }

    private void PopulateLeftoverReview(IReadOnlyList<LeftoverItem> leftovers)
    {
        _allLeftovers = leftovers
            .OrderBy(l => l.Confidence)
            .ThenBy(l => l.Category)
            .ThenBy(l => l.TargetPath, StringComparer.OrdinalIgnoreCase)
            .Select(l => new LeftoverItemViewModel(l, OnLeftoverSelectionChanged))
            .ToList();

        _leftoverSearchQuery = string.Empty;
        OnPropertyChanged(nameof(LeftoverSearchQuery));
        RebuildLeftoverGroups();
        OnLeftoverSelectionChanged();
    }

    private void RebuildLeftoverGroups()
    {
        IEnumerable<LeftoverItemViewModel> query = _allLeftovers;
        if (!string.IsNullOrWhiteSpace(LeftoverSearchQuery))
        {
            var term = LeftoverSearchQuery.Trim();
            query = query.Where(l =>
                l.TargetPath.Contains(term, StringComparison.OrdinalIgnoreCase)
                || l.MatchReason.Contains(term, StringComparison.OrdinalIgnoreCase)
                || l.Model.AppDisplayName.Contains(term, StringComparison.OrdinalIgnoreCase));
        }

        LeftoverGroups.Clear();
        foreach (var grp in query.GroupBy(l => (l.Model.AppId, l.Model.AppDisplayName)))
        {
            LeftoverGroups.Add(new LeftoverGroupViewModel(grp.Key.AppId, grp.Key.AppDisplayName, grp));
        }
    }

    private void OnLeftoverSelectionChanged()
    {
        foreach (var grp in LeftoverGroups)
        {
            grp.RefreshCounts();
        }

        OnPropertyChanged(nameof(TotalLeftoverCount));
        OnPropertyChanged(nameof(SafeLeftoverCount));
        OnPropertyChanged(nameof(ReviewLeftoverCount));
        OnPropertyChanged(nameof(SelectedLeftoverCount));
        OnPropertyChanged(nameof(SelectedLeftoverSizeDisplay));
        OnPropertyChanged(nameof(HasLeftovers));
        OnPropertyChanged(nameof(HasNoLeftovers));
        OnPropertyChanged(nameof(CleanLeftoversCta));
        ExecuteCleanupCommand.RaiseCanExecuteChanged();
    }

    private void SetLeftoverSelection(Func<LeftoverItemViewModel, bool> predicate)
    {
        foreach (var item in _allLeftovers)
        {
            item.IsSelected = predicate(item);
        }

        OnLeftoverSelectionChanged();
    }

    private async Task ExecuteCleanupAsync()
    {
        var selectedItems = _allLeftovers.Where(l => l.IsSelected).Select(l => l.Model).ToList();
        if (selectedItems.Count == 0)
        {
            return;
        }

        if (!IsDryRunMode && ConfirmActionRequested is not null)
        {
            var mode = UseRecycleBin ? "move files to the Recycle Bin" : "PERMANENTLY delete files";
            var regNote = BackupRegistryBeforeDelete && selectedItems.Any(i => i.IsRegistryItem)
                ? "\n\nA temporary .reg backup will be created before any registry keys are removed."
                : string.Empty;

            var ok = ConfirmActionRequested(
                $"Confirm Leftover Cleanup ({selectedItems.Count} items)",
                $"CleanSweep will {mode} and remove {selectedItems.Count} verified leftover item(s).{regNote}\n\nAll items are double-checked by SafetyGuard to protect Windows and other installed apps.");
            if (!ok)
            {
                return;
            }
        }

        IsCleaningLeftovers = true;
        _activeOperationCts?.Dispose();
        _activeOperationCts = new CancellationTokenSource();

        try
        {
            var options = new CleanupOptions
            {
                UseRecycleBin = UseRecycleBin,
                BackupRegistryBeforeDelete = BackupRegistryBeforeDelete,
                DryRun = IsDryRunMode
            };

            var summary = await _leftoverCleaner.CleanAsync(
                selectedItems,
                _batchAppLookup,
                _remainingAfterBatch,
                options,
                cancellationToken: _activeOperationCts.Token);

            LastCleanupSummary = summary;
            CleanupResults.Clear();
            foreach (var r in summary.Results)
            {
                CleanupResults.Add(r);
            }

            CurrentScreen = ActiveScreen.CleanupComplete;
        }
        finally
        {
            IsCleaningLeftovers = false;
        }
    }

    private async Task ReturnToAppsAsync()
    {
        ClearAppSelection();
        CurrentScreen = ActiveScreen.AppList;
        await LoadAppsAsync();
    }

    private void CancelActiveOperation()
    {
        _activeOperationCts?.Cancel();
    }

    public static void OpenInExplorer(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains('"') || path.Any(char.IsControl))
        {
            return;
        }

        try
        {
            var full = Path.GetFullPath(path);
            var psi = new ProcessStartInfo
            {
                FileName = SystemBinaryResolver.ExplorerExe,
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false
            };

            if (File.Exists(full))
            {
                psi.ArgumentList.Add($"/select,{full}");
                Process.Start(psi);
            }
            else if (Directory.Exists(full))
            {
                psi.ArgumentList.Add(full);
                Process.Start(psi);
            }
        }
        catch
        {
            // Ignore shell launch errors.
        }
    }
}
