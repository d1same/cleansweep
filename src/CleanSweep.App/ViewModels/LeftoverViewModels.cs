using System.Collections.ObjectModel;
using CleanSweep.Core.Models;

namespace CleanSweep.App.ViewModels;

public sealed class BatchQueueItemViewModel : ObservableObject
{
    private BatchItemStatus _status = BatchItemStatus.Pending;
    private string _message = "Queued";
    private int _leftoversFound;
    private int _blockedCount;

    public BatchQueueItemViewModel(InstalledApp app)
    {
        App = app;
    }

    public InstalledApp App { get; }
    public string DisplayName => App.DisplayName;
    public string Publisher => string.IsNullOrWhiteSpace(App.Publisher) ? "Unknown publisher" : App.Publisher;

    public BatchItemStatus Status
    {
        get => _status;
        set
        {
            if (SetProperty(ref _status, value))
            {
                OnPropertyChanged(nameof(StatusLabel));
                OnPropertyChanged(nameof(IsActive));
                OnPropertyChanged(nameof(IsSuccess));
                OnPropertyChanged(nameof(IsFailure));
            }
        }
    }

    public string Message
    {
        get => _message;
        set => SetProperty(ref _message, value);
    }

    public int LeftoversFound
    {
        get => _leftoversFound;
        set
        {
            if (SetProperty(ref _leftoversFound, value))
            {
                OnPropertyChanged(nameof(LeftoversLabel));
            }
        }
    }

    public int BlockedCount
    {
        get => _blockedCount;
        set => SetProperty(ref _blockedCount, value);
    }

    public string StatusLabel => Status switch
    {
        BatchItemStatus.Pending => "Queued",
        BatchItemStatus.CreatingRestorePoint => "Restore Point",
        BatchItemStatus.Uninstalling => "Uninstalling...",
        BatchItemStatus.WaitingForCompletion => "Finalizing...",
        BatchItemStatus.ScanningLeftovers => "Scanning...",
        BatchItemStatus.Completed => "Uninstalled",
        BatchItemStatus.ForceRemoved => "Force Ready",
        BatchItemStatus.Skipped => "Skipped",
        BatchItemStatus.Failed => "Failed",
        _ => Status.ToString()
    };

    public string LeftoversLabel => LeftoversFound > 0 ? $"{LeftoversFound} leftovers" : "";
    public bool IsActive => Status is BatchItemStatus.CreatingRestorePoint or BatchItemStatus.Uninstalling or BatchItemStatus.WaitingForCompletion or BatchItemStatus.ScanningLeftovers;
    public bool IsSuccess => Status is BatchItemStatus.Completed or BatchItemStatus.ForceRemoved;
    public bool IsFailure => Status == BatchItemStatus.Failed;
}

public sealed class LeftoverItemViewModel : ObservableObject
{
    private bool _isSelected;
    private readonly Action? _onSelectionChanged;

    public LeftoverItemViewModel(LeftoverItem model, Action? onSelectionChanged = null)
    {
        Model = model;
        _isSelected = model.DefaultSelected;
        _onSelectionChanged = onSelectionChanged;
    }

    public LeftoverItem Model { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                _onSelectionChanged?.Invoke();
            }
        }
    }

    public string TargetPath => Model.TargetPath;
    public string MatchReason => Model.MatchReason;
    public LeftoverConfidence Confidence => Model.Confidence;
    public LeftoverCategory Category => Model.Category;
    public bool IsSafe => Model.Confidence == LeftoverConfidence.Safe;
    public bool IsReview => Model.Confidence == LeftoverConfidence.Review;
    public bool IsRegistryItem => Model.IsRegistryItem;
    public long SizeBytes => Model.SizeBytes;
    public string SizeDisplay => Model.IsRegistryItem ? "Registry" : ByteFormatter.Format(Model.SizeBytes);

    public string ConfidenceLabel => Model.Confidence == LeftoverConfidence.Safe ? "SAFE" : "REVIEW";

    public string CategoryLabel => Model.Category switch
    {
        LeftoverCategory.Directory => "Folder",
        LeftoverCategory.File => "File",
        LeftoverCategory.RegistryKey => "Reg Key",
        LeftoverCategory.RegistryValue => "Reg Value",
        LeftoverCategory.Shortcut => "Shortcut",
        LeftoverCategory.StartupEntry => "Startup",
        _ => Model.Category.ToString()
    };
}

public sealed class LeftoverGroupViewModel : ObservableObject
{
    private bool _isExpanded = true;

    public LeftoverGroupViewModel(string appId, string appDisplayName, IEnumerable<LeftoverItemViewModel> items)
    {
        AppId = appId;
        AppDisplayName = appDisplayName;
        Items = new ObservableCollection<LeftoverItemViewModel>(items);
    }

    public string AppId { get; }
    public string AppDisplayName { get; }
    public ObservableCollection<LeftoverItemViewModel> Items { get; }

    public bool IsExpanded
    {
        get => _isExpanded;
        set => SetProperty(ref _isExpanded, value);
    }

    public int TotalCount => Items.Count;
    public int SelectedCount => Items.Count(i => i.IsSelected);
    public int SafeCount => Items.Count(i => i.IsSafe);
    public int ReviewCount => Items.Count(i => i.IsReview);
    public string SummaryLabel => $"{SelectedCount}/{TotalCount} selected • {ByteFormatter.Format(Items.Where(i => i.IsSelected).Sum(i => i.SizeBytes))}";

    public void RefreshCounts()
    {
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(SummaryLabel));
    }
}
