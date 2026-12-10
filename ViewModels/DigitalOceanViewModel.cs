using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// DigitalOcean: accounts (a name, a personal access token and an optional proxy each, stored sealed with the
/// per-install key so dynamic DNS runs in the background with nothing to unlock), the account's droplets (status,
/// addresses, power), its cloud firewalls (rules, edited and saved as a whole) and its DNS (domains, their records and
/// zone files, dynamic DNS).
///
/// Split by area: this file = the selected account, the API client, tabs and the status line; .Accounts = the account
/// form and the store; .Droplets = the droplet list, details and power actions; .Firewalls = rules, the rule editor and
/// the save preview; .Dns = domains, records and the zone file; .Ddns = dynamic DNS jobs of this tool; .Models = the
/// bound item classes. Modeled on the Hetzner tool: the same patterns, DigitalOcean's API.
/// </summary>
public partial class DigitalOceanViewModel : ObservableObject
{
    public ObservableCollection<DoAccount> Accounts { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAccount), nameof(ShowTabs), nameof(ShowEmptyCard), nameof(EmptyTitle), nameof(EmptyText))]
    private DoAccount? _selectedAccount;

    /// <summary>A request that blocks the main actions is running.</summary>
    [ObservableProperty] private bool _isBusy;
    private int _busyCount;

    [ObservableProperty] private string _statusMessage = "Add a DigitalOcean account with its API token to start.";
    [ObservableProperty] private bool _statusIsError;

    /// <summary>The selected account answered (its droplets loaded once, or it may not read them): the tabs show.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowTabs), nameof(ShowEmptyCard), nameof(EmptyTitle), nameof(EmptyText))]
    private bool _isConnected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyCard), nameof(EmptyTitle), nameof(EmptyText))]
    private bool _isConnecting;

    /// <summary>Why the first load failed: "" · "auth" (token refused) · "other".</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EmptyTitle), nameof(EmptyText))]
    private string _connectProblem = string.Empty;

    /// <summary>0 Droplets · 1 Firewalls · 2 DNS. Each loads on its first open per account.</summary>
    [ObservableProperty] private int _selectedTabIndex;

    public const int TabDroplets = 0, TabFirewalls = 1, TabDns = 2;

    public bool HasAccounts => Accounts.Count > 0;
    public bool HasAccount => SelectedAccount != null;
    public bool ShowTabs => HasAccount && IsConnected;
    public bool ShowEmptyCard => !ShowTabs && (!IsAccountFormOpen || !HasAccounts);

    public string EmptyTitle => !HasAccounts ? "Add your DigitalOcean account"
        : IsConnecting ? "Connecting to DigitalOcean…"
        : ConnectProblem == "auth" ? "DigitalOcean refused this token"
        : ConnectProblem == "other" ? "Couldn't reach DigitalOcean"
        : "Not connected";

    public string EmptyText => !HasAccounts
        ? "In the DigitalOcean control panel open API → Tokens → Generate New Token. Full Access lets you manage droplets, firewalls and DNS here (Read Only lets you look). Copy the token: DigitalOcean shows it once."
        : IsConnecting ? "Loading this account's droplets."
        : ConnectProblem == "auth" ? "The token may be mistyped, expired or deleted. Edit the account and paste a new one."
        : ConnectProblem == "other" ? "Check your connection or set a proxy (Edit), then try again. Details below."
        : "Connect to load this account.";

    private readonly IToolLinks? _links;

    // The API client of the selected account (made on first use), and the session everything it started runs under: an
    // account switch or an edit cancels it, so a late answer can't land in the next account's lists.
    private DigitalOceanApi? _api;
    private CancellationTokenSource _sessionCts = new();
    private int _sessionGen;

    public DigitalOceanViewModel(IToolLinks? links = null)
    {
        _links = links;
        _selectedTabIndex = Math.Clamp(ProfileService.Instance.GetInt("digitalocean.tab", TabDroplets), TabDroplets, TabDns);
        Accounts.CollectionChanged += (_, _) =>
        {
            OnPropertyChanged(nameof(HasAccounts));
            OnPropertyChanged(nameof(CanCancelForm));
            OnPropertyChanged(nameof(ShowAddFromEmpty));
            OnPropertyChanged(nameof(ShowEmptyCard));
            OnPropertyChanged(nameof(EmptyTitle));
            OnPropertyChanged(nameof(EmptyText));
        };
        InitDdns();
        LoadAccounts();
        MasterSession.RestoreApplied += OnRestoreApplied;
    }

    // ---------- the API client and the session ----------

    /// <summary>The selected account's client; null (with the reason in the status line) when there is none.</summary>
    private DigitalOceanApi? Api()
    {
        if (_api != null) return _api;
        if (SelectedAccount is not { } a) return null;
        try
        {
            var d = a.Data;
            bool proxy = d.UseProxy && d.Proxy.Trim().Length > 0;
            _api = DigitalOceanApi.Create(d.Token, proxy ? d.Proxy : null, proxy ? d.ProxyUser : null, proxy ? d.ProxyPass : null);
        }
        catch (ArgumentException ex) { SetError(ex.Message); }
        return _api;
    }

    /// <summary>Forget everything the previous account loaded (a switch, an edit, a removal).</summary>
    private void ClearSession()
    {
        _sessionCts.Cancel();
        _sessionCts.Dispose();
        _sessionCts = new CancellationTokenSource();
        _sessionGen++;
        _api?.Dispose();
        _api = null;
        _busyCount = 0;
        IsBusy = false;
        IsConnected = false;
        IsConnecting = false;
        ConnectProblem = string.Empty;
        ClearDroplets();
        ClearFirewalls();
        ClearDns();
    }

    // (token, generation) for one piece of work; Stale() after an await says the account changed meanwhile
    private (CancellationToken Ct, int Gen) Session() => (_sessionCts.Token, _sessionGen);
    private bool Stale(int gen) => gen != _sessionGen;

    partial void OnSelectedAccountChanged(DoAccount? value)
    {
        ConfirmRemove = false;
        ClearSession();
        if (value is null)
        {
            ProfileService.Instance.Remove(DigitalOceanStore.ActiveKey);
            SetStatus(HasAccounts ? "Choose an account." : "Add a DigitalOcean account with its API token to start.");
            return;
        }
        ProfileService.Instance.SetSetting(DigitalOceanStore.ActiveKey, value.Data.Id);
        if (IsAccountFormOpen && !IsAddingAccount) OpenForm(adding: false);
        Fire(ConnectAsync, "connect");
    }

    partial void OnSelectedTabIndexChanged(int value)
    {
        ProfileService.Instance.SetSetting("digitalocean.tab", value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (IsConnected) Fire(EnsureTabLoadedAsync, "load this tab");
    }

    /// <summary>Load the account: its droplets first (that is also the token's check), then the open tab.</summary>
    [RelayCommand]
    private async Task ConnectAsync()
    {
        if (SelectedAccount is null || IsConnecting) return;
        int gen = _sessionGen;
        IsConnecting = true;
        ConnectProblem = string.Empty;
        bool ok;
        try { ok = await LoadDropletsAsync(); }
        // a connect of the account switched away from must not clear the flag of the one that replaced it
        finally { if (!Stale(gen)) IsConnecting = false; }
        if (!ok || Stale(gen)) return;
        IsConnected = true;
        await EnsureTabLoadedAsync();
    }

    private async Task EnsureTabLoadedAsync()
    {
        switch (SelectedTabIndex)
        {
            case TabFirewalls when !FirewallsLoaded: await LoadFirewallsAsync(); break;
            case TabDns when !DomainsLoaded: await LoadDomainsAsync(keepDomain: null); break;
        }
    }

    /// <summary>The refresh button: the open tab again.</summary>
    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (!IsConnected) { await ConnectAsync(); return; }
        switch (SelectedTabIndex)
        {
            case TabDroplets: await LoadDropletsAsync(); break;
            case TabFirewalls when RulesInProgress:
                // a reload would put DigitalOcean's rules over the user's draft
                SetStatus("Save or discard your rule changes first: reloading would replace them.");
                break;
            case TabFirewalls: await LoadFirewallsAsync(); break;
            default: await LoadDomainsAsync(keepDomain: SelectedDomain?.Name); break;
        }
    }

    /// <summary>A page over the tool is open (an editor, a preview, the zone file, dynamic DNS): the tool under it takes
    /// no input, so the keyboard can't reach, say, the record list while the record editor is open.</summary>
    public bool IsOverlayOpen => IsRuleEditorOpen || IsRulePreviewOpen || IsRecordEditorOpen || IsAddDomainOpen || IsZoneFileOpen || IsDdnsOpen;

    /// <summary>
    /// Start work without waiting for it (a load a selection starts). A failure it doesn't report itself still reaches
    /// the status line, and the crash log, instead of vanishing with the task.
    /// </summary>
    private void Fire(Func<Task> work, string doing)
    {
        _ = Run();

        async Task Run()
        {
            try { await work(); }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                CrashLog.Write("DigitalOcean." + doing, ex);
                SetError($"Couldn't {doing}: {ex.Message}");
            }
        }
    }

    /// <summary>The items with their ids made unique, the last one read winning (a list that changed while it was paged
    /// can repeat an item), in the order first seen.</summary>
    internal static List<T> LastById<T, TKey>(IEnumerable<T> items, Func<T, TKey> id) where TKey : notnull
    {
        var byId = new Dictionary<TKey, T>();
        var order = new List<TKey>();
        foreach (var item in items)
        {
            TKey key = id(item);
            if (!byId.ContainsKey(key)) order.Add(key);
            byId[key] = item;
        }
        return order.Select(k => byId[k]).ToList();
    }

    /// <summary>Droplet names by id, for what a firewall applies to (a repeated id doesn't throw: the last wins).</summary>
    private Dictionary<long, string> DropletNames()
    {
        var names = new Dictionary<long, string>();
        foreach (var d in Droplets) names[d.Id] = d.Name;
        return names;
    }

    // ---------- busy + status ----------

    private void BeginBusy()
    {
        _busyCount++;
        IsBusy = true;
    }

    private void EndBusy(int gen)
    {
        if (Stale(gen)) return;   // ClearSession reset the count
        _busyCount = Math.Max(0, _busyCount - 1);
        IsBusy = _busyCount > 0;
    }

    public void SetStatus(string text)
    {
        StatusIsError = false;
        StatusMessage = text;
    }

    public void SetError(string text)
    {
        StatusIsError = true;
        StatusMessage = text;
    }

    /// <summary>A refused call: a 401 marks the connection as refused, a 403 on a change marks the account read-only (the
    /// note says how to get a token that may change it). The error goes to the status line.</summary>
    private void Report(DoResponse r, string doing)
    {
        if (r.ReadOnly) MarkReadOnly(true);
        if (r.AuthFailed) ConnectProblem = "auth";
        SetError($"Couldn't {doing}: {r.Error}");
    }

    private void Report(DoListResponse r, string doing)
        => Report(new DoResponse { Status = r.Status, Error = r.Error, Code = r.Code, AuthFailed = r.AuthFailed, ReadOnly = r.ReadOnly, Forbidden = r.Forbidden, Scope = r.Scope }, doing);

    /// <summary>A change went through: the token can write after all (a new token), so the read-only note goes.</summary>
    private void WriteWorked() => MarkReadOnly(false);

    private void MarkReadOnly(bool value)
    {
        if (SelectedAccount is not { } a || a.ReadOnly == value) return;
        a.ReadOnly = value;
        SaveAccounts();
    }

    // posts a progress report from a background poll to the UI thread
    private static void OnUi(Action a)
    {
        if (Dispatcher.UIThread.CheckAccess()) a();
        else Dispatcher.UIThread.Post(a);
    }
}
