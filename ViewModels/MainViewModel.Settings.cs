using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;

namespace Echoes.ViewModels;

// Settings in the About box besides the theme and the tab size (MainWindowViewModel.cs): the tabs on one row or on
// several, and opening Echoes at sign-in (the same login entry as the Monitor's "Open Echoes when I sign in").
public partial class MainViewModel
{
    private const string TabRowsKey = "shell.tabRows";

    /// <summary>The desktop's tabs: 0 one row (they narrow, down to their glyph, as more open), 1 as many rows as they need
    /// (the default). The desktop shell applies it (MainView.ApplyTabRows).</summary>
    public int TabRowsChoice
    {
        get => SavedTabRows();
        set
        {
            if (value is < 0 or > 1 || value == SavedTabRows()) return;
            ProfileService.Instance.SetSetting(TabRowsKey, value == 0 ? "one" : "rows");
            OnPropertyChanged();
        }
    }

    /// <summary>The saved <see cref="TabRowsChoice"/>; several rows when none was picked.</summary>
    public static int SavedTabRows() => ProfileService.Instance.GetSetting(TabRowsKey) == "one" ? 0 : 1;

    // ---- open at sign-in ----

    /// <summary>Where the desktop head has armed it (Windows, macOS, Linux; not a phone, a test or the designer).</summary>
    public bool ShowOpenAtLogin => AutoStart.IsSupported && !AppPlatform.IsMobile;

    [ObservableProperty] private bool _openAtLogin;
    [ObservableProperty] private string _openAtLoginNote = string.Empty;
    [ObservableProperty] private bool _openAtLoginNoteIsError;
    [ObservableProperty] private bool _canUseThisCopyAtLogin;

    private bool _syncingLogin;   // OpenAtLogin is being set FROM the system: not written back

    public bool HasOpenAtLoginNote => OpenAtLoginNote.Length > 0;

    partial void OnOpenAtLoginNoteChanged(string value) => OnPropertyChanged(nameof(HasOpenAtLoginNote));

    partial void OnOpenAtLoginChanged(bool value)
    {
        if (_syncingLogin || !AutoStart.IsSupported) return;
        string? error = value ? AutoStart.Enable() : AutoStart.Disable();
        // Posted: this runs inside the check box's own write to the property, and a change made in the middle of that
        // doesn't reach the box: after a failure it would stay ticked while nothing is registered.
        Dispatcher.UIThread.Post(() => SyncOpenAtLogin(error));
    }

    /// <summary>"Use this copy": the entry starts another copy of Echoes; point it at this one.</summary>
    [RelayCommand]
    private void UseThisCopyAtLogin() => SyncOpenAtLogin(AutoStart.Enable());

    // Shows what is really registered (Task Manager, the Monitor's setting or another copy may have changed it); error:
    // why the last change failed. An entry whose program is gone (Echoes moved) is pointed at this copy on the spot.
    private void SyncOpenAtLogin(string? error = null)
    {
        if (!AutoStart.IsSupported) return;
        var status = AutoStart.Read();
        if (status.State == AutoStartState.Moved && error is null)
        {
            error = AutoStart.Enable();
            status = AutoStart.Read();
        }
        _syncingLogin = true;
        try { OpenAtLogin = status.State != AutoStartState.Off; }
        finally { _syncingLogin = false; }
        CanUseThisCopyAtLogin = error is null && status.State == AutoStartState.OtherCopy;
        OpenAtLoginNoteIsError = error is not null;
        OpenAtLoginNote = error
            ?? (status.State == AutoStartState.OtherCopy ? "Opens the copy at " + status.RegisteredPath : string.Empty);
    }
}
