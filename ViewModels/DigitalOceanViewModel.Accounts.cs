using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Echoes.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace Echoes.ViewModels;

/// <summary>
/// Accounts: the add / edit form (name, token, proxy), the token check before anything is saved, removal (asks first),
/// the restored-account confirmation and the store (<see cref="DigitalOceanStore"/>).
///
/// The token is never shown again once saved: editing an account leaves the token box empty, and only a token typed
/// there replaces the saved one. A new or replaced token is checked with DigitalOcean first (one GET of the account);
/// whether it may write shows only when DigitalOcean refuses a change, which then marks the account read-only.
/// </summary>
public partial class DigitalOceanViewModel
{
    public ObservableCollection<string> ProxyHistory => HistoryService.Instance.Get("digitalocean.proxy");

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyCard), nameof(FormTitle), nameof(FormHint), nameof(TokenPlaceholder), nameof(CanCancelForm),
                              nameof(ShowAddFromEmpty))]
    private bool _isAccountFormOpen;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FormTitle), nameof(FormHint), nameof(TokenPlaceholder), nameof(IsEditingAccount))]
    private bool _isAddingAccount;
    [ObservableProperty] private string _formName = string.Empty;
    /// <summary>The token box (never filled from a saved account; emptied once saved).</summary>
    [ObservableProperty] private string _formToken = string.Empty;
    [ObservableProperty] private bool _formUseProxy;
    [ObservableProperty] private string _formProxy = string.Empty;
    [ObservableProperty] private string _formProxyUser = string.Empty;
    [ObservableProperty] private string _formProxyPass = string.Empty;
    [ObservableProperty] private string _formError = string.Empty;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SubmitLabel))]
    private bool _isCheckingToken;
    /// <summary>The check couldn't reach DigitalOcean (not a refusal): the account may be saved without it.</summary>
    [ObservableProperty] private bool _canSaveUnchecked;
    [ObservableProperty] private bool _confirmRemove;
    /// <summary>The saved list didn't open this run (no device key): it is kept, and nothing may be saved over it.</summary>
    [ObservableProperty] private bool _storeUnreadable;
    /// <summary>The saved list was sealed by another install and is gone; or the accounts are kept for this session.</summary>
    [ObservableProperty] private string _storeNote = string.Empty;

    public bool IsEditingAccount => !IsAddingAccount;
    public bool CanCancelForm => HasAccounts;
    /// <summary>The empty page's own Add account button (not while the form is open above it).</summary>
    public bool ShowAddFromEmpty => !HasAccounts && !IsAccountFormOpen;
    public string FormTitle => IsAddingAccount ? "Add an account" : "Edit account";
    public string FormHint => IsAddingAccount
        ? "Paste a personal access token of your DigitalOcean account or team. It is checked with DigitalOcean, then kept encrypted on this device."
        : "Leave the token empty to keep the saved one. A new token is checked with DigitalOcean before it replaces it.";
    public string TokenPlaceholder => IsAddingAccount ? "Paste the personal access token" : "Saved (paste a new one to replace)";
    public string SubmitLabel => IsCheckingToken ? "Checking…" : "Check and save";
    public bool HasStoreNote => StoreNote.Length > 0;

    partial void OnStoreNoteChanged(string value) => OnPropertyChanged(nameof(HasStoreNote));

    private CancellationTokenSource? _checkCts;

    // ---------- the store ----------

    private void LoadAccounts()
    {
        var list = DigitalOceanStore.Load(ProfileService.Instance, out var result);
        StoreUnreadable = result == DigitalOceanStore.LoadResult.Unreadable;
        StoreNote = result switch
        {
            DigitalOceanStore.LoadResult.Unreadable => "Your saved accounts can't be opened right now (the device key is unavailable). They are kept; restart Echoes.",
            DigitalOceanStore.LoadResult.Lost => "Saved accounts from another device (or a restored profile) can't be opened here. Add them again.",
            _ => string.Empty,
        };
        Accounts.Clear();
        foreach (var d in list) Accounts.Add(new DoAccount(d));
        string active = ProfileService.Instance.GetSetting(DigitalOceanStore.ActiveKey) ?? string.Empty;
        SelectedAccount = Accounts.FirstOrDefault(a => a.Data.Id == active) ?? Accounts.FirstOrDefault();
        if (Accounts.Count == 0 && !StoreUnreadable) OpenForm(adding: true);
        SyncDdnsAccounts();
    }

    /// <summary>Write the list (sealed). Where this device can't seal, the accounts last for this session only.</summary>
    private void SaveAccounts()
    {
        if (StoreUnreadable) return;   // never over a list a later run may still open
        bool stored = DigitalOceanStore.Save(ProfileService.Instance, Accounts.Select(a => a.Data).ToList());
        StoreNote = stored ? string.Empty : "This device can't store secrets safely: your accounts are kept for this session only.";
    }

    // A backup restore replaced the profile: read the accounts again (nothing in memory is written back).
    private void OnRestoreApplied()
    {
        if (Avalonia.Threading.Dispatcher.UIThread.CheckAccess()) ReloadAfterRestore();
        else Avalonia.Threading.Dispatcher.UIThread.Post(ReloadAfterRestore);
    }

    private void ReloadAfterRestore()
    {
        CloseForm();
        SelectedAccount = null;
        LoadAccounts();
    }

    // ---------- the form ----------

    [RelayCommand]
    private void AddAccount() => OpenForm(adding: true);

    [RelayCommand]
    private void EditAccount()
    {
        if (SelectedAccount is null) return;
        OpenForm(adding: false);
    }

    private void OpenForm(bool adding)
    {
        _checkCts?.Cancel();
        IsCheckingToken = false;
        IsAddingAccount = adding || SelectedAccount is null;
        var d = IsAddingAccount ? null : SelectedAccount!.Data;
        FormName = d?.Name ?? string.Empty;
        FormToken = string.Empty;
        FormUseProxy = d?.UseProxy ?? false;
        FormProxy = d?.Proxy ?? string.Empty;
        FormProxyUser = d?.ProxyUser ?? string.Empty;
        FormProxyPass = d?.ProxyPass ?? string.Empty;
        FormError = string.Empty;
        ForgetUnchecked();
        ConfirmRemove = false;
        IsAccountFormOpen = true;
    }

    [RelayCommand]
    private void CancelAccount() => CloseForm();

    private void CloseForm()
    {
        _checkCts?.Cancel();
        IsCheckingToken = false;
        IsAccountFormOpen = false;
        FormToken = string.Empty;
        FormProxyPass = string.Empty;
        FormError = string.Empty;
        ForgetUnchecked();
        ConfirmRemove = false;
    }

    /// <summary>The form's data as an account (null with <see cref="FormError"/> set when something is missing).</summary>
    private DoAccountData? DraftFromForm()
    {
        if (StoreUnreadable)
        {
            FormError = "Your saved accounts can't be opened right now. Restart Echoes before changing them.";
            return null;
        }
        string token = FormToken.Trim();
        var current = IsAddingAccount ? null : SelectedAccount?.Data;
        if (token.Length == 0 && current is null)
        {
            FormError = "Paste the account's personal access token (DigitalOcean control panel → API → Tokens).";
            return null;
        }
        // never echo what was typed: a near-miss is still most of a secret
        if (token.Length > 0 && !DigitalOceanApi.IsTokenShape(token))
        {
            FormError = "That doesn't look like an API token: it has spaces, line breaks or other characters a token doesn't have.";
            return null;
        }
        if (IsAddingAccount && Accounts.Count >= DigitalOceanStore.MaxAccounts)
        {
            FormError = $"At most {DigitalOceanStore.MaxAccounts} accounts can be saved.";
            return null;
        }
        string proxy = FormProxy.Trim();
        if (FormUseProxy && proxy.Length > 0 && !HttpHelper.TryParseProxy(proxy, out _))
        {
            FormError = "Invalid proxy address. Use host:port (e.g. 127.0.0.1:1080).";
            return null;
        }
        string name = FormName.Trim();
        if (name.Length > 60) name = name[..60];
        var draft = current?.Clone() ?? new DoAccountData { Id = DigitalOceanStore.NewId() };
        if (name.Length == 0) name = current?.Name is { Length: > 0 } old ? old : NextName();
        draft.Name = name;
        if (token.Length > 0 && token != draft.Token)
        {
            draft.Token = token;
            draft.ReadOnly = false;   // a new token: whether it may write is learned again
            draft.Restored = false;   // ...and it is the user's own, typed here, not a backup's
        }
        draft.UseProxy = FormUseProxy && proxy.Length > 0;
        draft.Proxy = proxy;
        draft.ProxyUser = FormProxyUser.Trim();
        draft.ProxyPass = FormProxyPass;
        // another account with this very token: one is enough
        if (Accounts.Any(a => a.Data.Id != draft.Id && a.Data.Token == draft.Token))
        {
            FormError = "This token is already saved as another account.";
            return null;
        }
        return draft;
    }

    private string NextName()
    {
        for (int i = 1; ; i++)
        {
            string n = i == 1 ? "My account" : $"My account {i}";
            if (Accounts.All(a => !string.Equals(a.Name, n, StringComparison.OrdinalIgnoreCase))) return n;
        }
    }

    /// <summary>Check the token with DigitalOcean (one GET of the account), then save. A refused token isn't saved.</summary>
    [RelayCommand]
    private async Task SubmitAccountAsync()
    {
        if (IsCheckingToken) return;
        FormError = string.Empty;
        ForgetUnchecked();
        if (DraftFromForm() is not { } draft) return;
        var current = IsAddingAccount ? null : SelectedAccount?.Data;
        // only the name changed: nothing to check
        bool sameAccess = current != null && current.Token == draft.Token && current.UseProxy == draft.UseProxy && current.Proxy == draft.Proxy
                          && current.ProxyUser == draft.ProxyUser && current.ProxyPass == draft.ProxyPass;
        if (sameAccess)
        {
            Commit(draft, checkedText: null);
            return;
        }

        _checkCts?.Cancel();
        var cts = _checkCts = new CancellationTokenSource();
        IsCheckingToken = true;
        try
        {
            DigitalOceanApi api;
            try
            {
                api = DigitalOceanApi.Create(draft.Token, draft.UseProxy ? draft.Proxy : null, draft.UseProxy ? draft.ProxyUser : null,
                                             draft.UseProxy ? draft.ProxyPass : null);
            }
            catch (ArgumentException ex)
            {
                FormError = ex.Message;
                return;
            }
            DoResponse r;
            using (api)
            {
                try { r = await Task.Run(() => api.GetAsync("/account", cts.Token), cts.Token); }
                catch (OperationCanceledException) { return; }
            }
            if (cts.IsCancellationRequested) return;
            // A 403 is a token DigitalOcean knows whose custom scopes leave out account:read: it works for what it may do.
            if (!r.Success && !r.Forbidden)
            {
                FormError = r.AuthFailed
                    ? "DigitalOcean doesn't accept this token. Copy it again from the control panel (API → Tokens); it is shown only once, so you may need a new one."
                    : "The token couldn't be checked: " + r.Error;
                // unreachable (no answer, or the server's fault): the user may save it and connect later
                CanSaveUnchecked = !r.AuthFailed && (r.Status == 0 || r.Status >= 500);
                if (CanSaveUnchecked) _unchecked = draft;
                return;
            }
            if (draft.UseProxy && !draft.Proxy.Contains('@')) HistoryService.Instance.Add("digitalocean.proxy", draft.Proxy);
            Commit(draft, r.Success ? CheckedText(r.Body?["account"]) : "Token accepted (its scopes don't include reading the account).");
        }
        finally
        {
            if (ReferenceEquals(_checkCts, cts)) IsCheckingToken = false;
        }
    }

    /// <summary>What the token check says about the account: only its state (an account DigitalOcean locked or warns
    /// about can't, or soon can't, make changes), never its email or name.</summary>
    internal static string CheckedText(JsonNode? account)
    {
        var o = account as JsonObject;
        string status = CfJson.Str(o?["status"]);
        string message = DigitalOceanApi.Clip(CfJson.Str(o?["status_message"]).Trim(), 200);
        string why = message.Length > 0 ? ": " + message : ".";
        return status switch
        {
            "locked" => "Token works, but DigitalOcean has locked this account" + why,
            "warning" => "Token works, but DigitalOcean shows a warning on this account" + why,
            _ => "Token works.",
        };
    }

    private DoAccountData? _unchecked;   // the draft a failed check offered to save anyway

    /// <summary>Save without the check (DigitalOcean couldn't be reached); it connects once it can. Only what was checked
    /// can be saved this way: any change to the form since takes the offer back (<see cref="ForgetUnchecked"/>).</summary>
    [RelayCommand]
    private void SaveAccountAnyway()
    {
        if (_unchecked is not { } draft) return;
        ForgetUnchecked();
        Commit(draft, "Saved without a check.");
    }

    private void ForgetUnchecked()
    {
        _unchecked = null;
        CanSaveUnchecked = false;
    }

    // a field changed after a failed check: "Save anyway" would no longer save what is in the form
    partial void OnFormNameChanged(string value) => ForgetUnchecked();
    partial void OnFormTokenChanged(string value) => ForgetUnchecked();
    partial void OnFormUseProxyChanged(bool value) => ForgetUnchecked();
    partial void OnFormProxyChanged(string value) => ForgetUnchecked();
    partial void OnFormProxyUserChanged(string value) => ForgetUnchecked();
    partial void OnFormProxyPassChanged(string value) => ForgetUnchecked();

    private void Commit(DoAccountData draft, string? checkedText)
    {
        var existing = Accounts.FirstOrDefault(a => a.Data.Id == draft.Id);
        string? oldKey = existing is null ? null : DdnsService.DigitalOceanKeyOf(existing.Data.Token);
        bool tokenChanged = existing != null && existing.Data.Token != draft.Token;
        if (existing is null)
        {
            var a = new DoAccount(draft);
            Accounts.Add(a);
            SaveAccounts();
            CloseForm();
            SelectedAccount = a;   // connects
        }
        else
        {
            bool accessChanged = tokenChanged || existing.Data.UseProxy != draft.UseProxy || existing.Data.Proxy != draft.Proxy
                                 || existing.Data.ProxyUser != draft.ProxyUser || existing.Data.ProxyPass != draft.ProxyPass;
            existing.Replace(draft);
            SaveAccounts();
            CloseForm();
            if (oldKey != null) SyncDdnsAccount(existing, oldKey);
            if (accessChanged)
            {
                ClearSession();
                Fire(ConnectAsync, "connect");
            }
        }
        SetStatus((checkedText is null ? string.Empty : checkedText + " ") + $"{draft.Name} is saved, encrypted on this device.");
    }

    // ---------- remove ----------

    [RelayCommand]
    private void RequestRemoveAccount() => ConfirmRemove = SelectedAccount != null;

    [RelayCommand]
    private void CancelRemoveAccount() => ConfirmRemove = false;

    /// <summary>Remove the selected account: its token goes, and so do the dynamic DNS jobs that use it.</summary>
    [RelayCommand]
    private void RemoveAccount()
    {
        ConfirmRemove = false;
        if (SelectedAccount is not { } a || StoreUnreadable) return;
        string key = DdnsService.DigitalOceanKeyOf(a.Data.Token);
        int index = Accounts.IndexOf(a);
        Accounts.Remove(a);
        SaveAccounts();
        if (Accounts.All(o => o.Data.Token != a.Data.Token)) DdnsService.Instance.RemoveAccount(key);
        CloseForm();
        SelectedAccount = Accounts.Count == 0 ? null : Accounts[Math.Clamp(index, 0, Accounts.Count - 1)];
        if (Accounts.Count == 0) OpenForm(adding: true);
        SetStatus($"{a.Name} was removed from Echoes, with its token and its dynamic DNS records.");
    }

    // ---------- a restored account ----------

    /// <summary>The user confirms an account that came with a backup: dynamic DNS may now use its token.</summary>
    [RelayCommand]
    private void ConfirmRestoredAccount()
    {
        if (SelectedAccount is not { Restored: true } a) return;
        a.Restored = false;
        SaveAccounts();
        SyncDdnsAccount(a, DdnsService.DigitalOceanKeyOf(a.Data.Token));
        SetStatus($"{a.Name} is confirmed. Its dynamic DNS records use it again.");
    }

    /// <summary>The account's credentials as a dynamic DNS job keeps them.</summary>
    private static DdnsService.Credentials DdnsCred(DoAccountData d)
    {
        bool proxy = d.UseProxy && d.Proxy.Trim().Length > 0;
        return DdnsService.Credentials.ForDigitalOcean(d.Token, proxy ? d.Proxy : null, proxy ? d.ProxyUser : null, proxy ? d.ProxyPass : null);
    }

    // The jobs of every account this user has confirmed take its current token, proxy and name. A restored account's
    // jobs wait: they keep their own sealed copy, which a backup from elsewhere can't open.
    private void SyncDdnsAccounts()
    {
        foreach (var a in Accounts)
            if (!a.Restored) SyncDdnsAccount(a, DdnsService.DigitalOceanKeyOf(a.Data.Token));
    }

    private static void SyncDdnsAccount(DoAccount a, string oldKey)
    {
        if (a.Restored) return;
        var cred = DdnsCred(a.Data);
        if (cred.IsUsable) DdnsService.Instance.UpdateAccount(oldKey, cred, a.Name);
    }
}
