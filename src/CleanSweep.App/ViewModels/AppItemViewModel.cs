using System.Windows.Media;
using CleanSweep.Core.Models;

namespace CleanSweep.App.ViewModels;

public sealed class AppItemViewModel : ObservableObject
{
    private bool _isSelected;
    private ImageSource? _icon;
    private readonly Action<AppItemViewModel>? _onSelectionChanged;

    public AppItemViewModel(InstalledApp model, Action<AppItemViewModel>? onSelectionChanged = null)
    {
        Model = model;
        _onSelectionChanged = onSelectionChanged;
        MonogramLetter = string.IsNullOrWhiteSpace(model.DisplayName)
            ? "?"
            : char.ToUpperInvariant(model.DisplayName.Trim()[0]).ToString();
    }

    public InstalledApp Model { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            if (SetProperty(ref _isSelected, value))
            {
                _onSelectionChanged?.Invoke(this);
            }
        }
    }

    public ImageSource? Icon
    {
        get => _icon;
        set
        {
            if (SetProperty(ref _icon, value))
            {
                OnPropertyChanged(nameof(HasIcon));
            }
        }
    }

    public bool HasIcon => _icon is not null;
    public string MonogramLetter { get; }

    public string DisplayName => Model.DisplayName;
    public string Publisher => string.IsNullOrWhiteSpace(Model.Publisher) ? "—" : Model.Publisher;
    public string Version => string.IsNullOrWhiteSpace(Model.DisplayVersion) ? "—" : Model.DisplayVersion;
    public string InstallDateDisplay => Model.InstallDate?.ToString("yyyy-MM-dd") ?? "—";
    public string SizeDisplay => ByteFormatter.Format(Model.EstimatedSizeBytes);
    public string InstallLocation => Model.InstallLocation;
    public bool IsStoreApp => Model.Source == AppSource.MicrosoftStore;
    public bool IsProtectedSystemApp => Model.IsProtectedSystemApp;
    public bool RequiresElevation => Model.RequiresElevation;

    public string TypeDisplay
    {
        get
        {
            if (Model.Source == AppSource.MicrosoftStore)
            {
                return "Store";
            }

            var installer = Model.InstallerType switch
            {
                InstallerType.Msi => "MSI",
                InstallerType.InnoSetup => "Inno",
                InstallerType.Nsis => "NSIS",
                InstallerType.Squirrel => "Squirrel",
                InstallerType.InstallShield => "InstallShield",
                _ => "Win32"
            };

            var scope = Model.Source switch
            {
                AppSource.Win32Machine64 => "x64",
                AppSource.Win32Machine32 => "x86",
                AppSource.Win32User64 => "User",
                AppSource.Win32User32 => "User",
                _ => ""
            };

            return string.IsNullOrEmpty(scope) ? installer : $"{installer} · {scope}";
        }
    }
}
